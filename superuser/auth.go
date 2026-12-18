package superuser

import (
	"context"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/mind-vm/authit/audit"
	authitcrypto "github.com/mind-vm/authit/crypto"
	"github.com/mind-vm/authit/ratelimit"
	"github.com/mind-vm/authit/store"
)

// Authenticate verifies email/password against the superuser table and
// issues a token pair scoped to this plane's audience.
//
// An operator with a second factor gets a LoginResult carrying only a
// TwoFactorToken; VerifyTwoFactorLogin completes the sign-in.
func (s *Service) Authenticate(ctx context.Context, email, password, userAgent, ipAddress string) (LoginResult, error) {
	// Normalised once so the account lookup and the email-keyed
	// failed-login counter agree; see store.NormalizeEmail.
	email = store.NormalizeEmail(email)

	if err := ratelimit.AllowEach(ctx, s.cfg.RateLimiter, "superuser-login:ip:"+ipAddress, "superuser-login:email:"+email); err != nil {
		s.audit.Log(ctx, audit.Event{
			Type: audit.EventSuperuserLoginFailed, Result: audit.ResultDenied,
			Email: email, UserAgent: userAgent, IPAddress: ipAddress,
			Metadata: map[string]any{"reason": "rate_limited"},
		})
		return LoginResult{}, err
	}

	// Checked before the account lookup, and keyed by email, so an unknown
	// address and a throttled one behave identically.
	throttled, err := s.throttled(ctx, email)
	if err != nil {
		return LoginResult{}, err
	}
	if throttled {
		s.audit.Log(ctx, audit.Event{
			Type: audit.EventSuperuserLoginLocked, Result: audit.ResultDenied,
			Email: email, UserAgent: userAgent, IPAddress: ipAddress,
		})
		return LoginResult{}, ErrAccountLocked
	}

	su, err := s.stores.Superusers.GetSuperuserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Same KDF work as a wrong password, so the response time does
			// not reveal which addresses are operators.
			s.cfg.PasswordHasher.Verify(password, s.dummy())
			s.recordFailedLogin(ctx, email)
			s.audit.Log(ctx, audit.Event{
				Type: audit.EventSuperuserLoginFailed, Result: audit.ResultFailure,
				Email: email, UserAgent: userAgent, IPAddress: ipAddress,
			})
			return LoginResult{}, ErrInvalidCredentials
		}
		return LoginResult{}, err
	}
	if s.stores.Lockouts != nil {
		locked, err := s.stores.Lockouts.IsAccountLocked(ctx, su.ID)
		if err != nil {
			return LoginResult{}, err
		}
		if locked {
			s.audit.Log(ctx, audit.Event{
				Type: audit.EventSuperuserLoginLocked, Result: audit.ResultDenied,
				ActorID: su.ID, Email: email, UserAgent: userAgent, IPAddress: ipAddress,
			})
			return LoginResult{}, ErrAccountLocked
		}
	}
	if !s.verifyPassword(password, su.PasswordHash) {
		s.recordFailedLogin(ctx, email)
		s.audit.Log(ctx, audit.Event{
			Type: audit.EventSuperuserLoginFailed, Result: audit.ResultFailure,
			ActorID: su.ID, Email: email, UserAgent: userAgent, IPAddress: ipAddress,
		})
		return LoginResult{}, ErrInvalidCredentials
	}
	// Correct password: the one point the plaintext is available to upgrade
	// a hash written by an older algorithm. Best-effort -- the stored hash
	// stays valid if this fails, so it must never fail the login.
	if s.cfg.PasswordHasher.NeedsRehash(su.PasswordHash) {
		if hash, err := s.cfg.PasswordHasher.Hash(password); err == nil {
			su.PasswordHash = hash
			su.UpdatedAt = time.Now()
			_ = s.stores.Superusers.UpdateSuperuser(ctx, su)
		}
	}

	if !su.IsActive {
		s.audit.Log(ctx, audit.Event{
			Type: audit.EventSuperuserLoginFailed, Result: audit.ResultDenied,
			ActorID: su.ID, Email: email, UserAgent: userAgent, IPAddress: ipAddress,
			Metadata: map[string]any{"reason": "inactive"},
		})
		return LoginResult{}, ErrInactive
	}
	// A second factor stops here with the failure counter left standing, so
	// guesses at the code share the password's budget; see
	// VerifyTwoFactorLogin.
	if pending, err := s.beginTwoFactorLogin(ctx, su.ID); err != nil {
		return LoginResult{}, err
	} else if pending != "" {
		return LoginResult{TwoFactorToken: pending}, nil
	}
	if s.stores.Lockouts != nil {
		_ = s.stores.Lockouts.ClearFailedLoginAttempts(ctx, email)
	}

	now := time.Now()
	su.LastLoginAt = &now
	_ = s.stores.Superusers.UpdateSuperuser(ctx, su)

	tokens, err := s.issueTokenPair(ctx, su.ID, su.Email, userAgent, ipAddress)
	if err != nil {
		return LoginResult{}, err
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventSuperuserLoginSucceeded, Result: audit.ResultSuccess,
		ActorID: su.ID, Email: su.Email, UserAgent: userAgent, IPAddress: ipAddress,
	})
	return LoginResult{Tokens: &tokens}, nil
}

// throttled reports whether email is in temporary lockout:
// MaxFailedLoginAttempts or more failures inside FailedLoginWindow. Like
// the user plane's equivalent it is derived from the attempts table rather
// than stored, so it lifts on its own as attempts age out. Always false
// when Stores.Lockouts is nil.
func (s *Service) throttled(ctx context.Context, email string) (bool, error) {
	if s.stores.Lockouts == nil {
		return false, nil
	}
	count, err := s.stores.Lockouts.CountRecentFailedLoginAttempts(ctx, email, time.Now().Add(-s.cfg.FailedLoginWindow))
	if err != nil {
		return false, err
	}
	return count >= s.cfg.MaxFailedLoginAttempts, nil
}

// recordFailedLogin records one failed attempt against email. It no longer
// locks the account -- see the user plane's recordFailedLogin for why, and
// store.LockoutStore for what LockAccount now means.
func (s *Service) recordFailedLogin(ctx context.Context, email string) {
	if s.stores.Lockouts == nil {
		return
	}
	id, err := authitcrypto.NewID()
	if err != nil {
		return
	}
	_ = s.stores.Lockouts.RecordFailedLoginAttempt(ctx, &store.FailedLoginAttempt{
		ID: id, Email: email, CreatedAt: time.Now(),
	})
}

// Refresh exchanges a valid, unrevoked superuser refresh token for a new
// token pair, rotating it.
func (s *Service) Refresh(ctx context.Context, refreshToken, userAgent, ipAddress string) (TokenPair, error) {
	hash := authitcrypto.HashToken(refreshToken)
	t, err := s.stores.RefreshTokens.GetSuperuserRefreshTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return TokenPair{}, ErrInvalidToken
		}
		return TokenPair{}, err
	}
	if time.Now().After(t.ExpiresAt) {
		return TokenPair{}, ErrInvalidToken
	}
	if t.RevokedAt != nil {
		// Replay of a token this plane already spent -- see the user
		// plane's Refresh for the reasoning. It matters more here: these
		// tokens can impersonate.
		s.revokeFamilyOnReuse(ctx, t, userAgent, ipAddress)
		return TokenPair{}, ErrInvalidToken
	}
	su, err := s.stores.Superusers.GetSuperuserByID(ctx, t.SuperuserID)
	if err != nil {
		return TokenPair{}, err
	}
	if !su.IsActive {
		return TokenPair{}, ErrInactive
	}
	// Rotation is consume-then-create; see the user plane's Refresh. The
	// consume is a compare-and-set, so of concurrent refreshes of one token
	// exactly one wins and the rest are reuse. The reuse handling stays
	// outside the transaction, because it must commit even though the call
	// returns an error.
	var tokens TokenPair
	err = store.RunInTx(ctx, s.stores.Tx, func(ctx context.Context) error {
		consumed, err := s.stores.RefreshTokens.ConsumeSuperuserRefreshToken(ctx, t.ID)
		if err != nil {
			return err
		}
		if !consumed {
			return errTokenSpent
		}
		tokens, err = s.issueTokenPair(ctx, su.ID, su.Email, userAgent, ipAddress)
		return err
	})
	if errors.Is(err, errTokenSpent) {
		s.revokeFamilyOnReuse(ctx, t, userAgent, ipAddress)
		return TokenPair{}, ErrInvalidToken
	}
	if err != nil {
		return TokenPair{}, err
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventSuperuserTokenRefreshed, Result: audit.ResultSuccess,
		ActorID: su.ID, Email: su.Email, UserAgent: userAgent, IPAddress: ipAddress,
	})
	return tokens, nil
}

// Logout revokes a single refresh token. Idempotent.
func (s *Service) Logout(ctx context.Context, refreshToken string) error {
	hash := authitcrypto.HashToken(refreshToken)
	t, err := s.stores.RefreshTokens.GetSuperuserRefreshTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if err := s.stores.RefreshTokens.RevokeSuperuserRefreshToken(ctx, t.ID); err != nil {
		return err
	}
	s.audit.Log(ctx, audit.Event{Type: audit.EventSuperuserLogout, Result: audit.ResultSuccess, ActorID: t.SuperuserID})
	return nil
}

func (s *Service) issueTokenPair(ctx context.Context, superuserID, email, userAgent, ipAddress string) (TokenPair, error) {
	rawRefresh, refreshHash, err := authitcrypto.GenerateOpaqueToken()
	if err != nil {
		return TokenPair{}, err
	}
	id, err := authitcrypto.NewID()
	if err != nil {
		return TokenPair{}, err
	}
	now := time.Now()
	rt := &store.SuperuserRefreshToken{
		ID: id, SuperuserID: superuserID, TokenHash: refreshHash,
		ExpiresAt: now.Add(s.cfg.RefreshTokenTTL), UserAgent: userAgent, IPAddress: ipAddress,
		CreatedAt: now,
	}
	if err := s.stores.RefreshTokens.CreateSuperuserRefreshToken(ctx, rt); err != nil {
		return TokenPair{}, err
	}

	expiresAt := now.Add(s.cfg.AccessTokenTTL)
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   superuserID,
			ID:        id,
			Audience:  jwt.ClaimStrings{s.cfg.Audience},
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		Email: email,
	}
	access, err := s.signer.Sign(&claims)
	if err != nil {
		return TokenPair{}, err
	}
	return TokenPair{AccessToken: access, RefreshToken: rawRefresh, ExpiresAt: expiresAt}, nil
}

// Verify validates a superuser access token, additionally requiring the
// configured audience so a valid user-plane token can never be accepted
// here.
func (s *Service) Verify(token string) (Claims, error) {
	var claims Claims
	if err := s.signer.Verify(token, &claims); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if !claims.HasAudience(s.cfg.Audience) {
		return Claims{}, ErrInvalidToken
	}
	return claims, nil
}

// errTokenSpent is how Refresh's transaction reports that a concurrent
// request consumed the token first. It never leaves the package.
var errTokenSpent = errors.New("authit/superuser: refresh token already spent")

// revokeFamilyOnReuse ends every session the operator holds after a spent
// token was presented, and records it. The caller returns ErrInvalidToken.
func (s *Service) revokeFamilyOnReuse(ctx context.Context, t *store.SuperuserRefreshToken, userAgent, ipAddress string) {
	result := audit.ResultSuccess
	if err := s.stores.RefreshTokens.RevokeAllSuperuserRefreshTokens(ctx, t.SuperuserID); err != nil {
		result = audit.ResultFailure
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventSuperuserTokenReuse, Result: result, ActorID: t.SuperuserID,
		UserAgent: userAgent, IPAddress: ipAddress,
		Metadata: map[string]any{"refresh_token_id": t.ID},
	})
}

// verifyPassword checks password against hash, running the hasher against a
// dummy hash when hash is empty so that case costs the same as any other.
func (s *Service) verifyPassword(password, hash string) bool {
	if hash == "" {
		s.cfg.PasswordHasher.Verify(password, s.dummy())
		return false
	}
	return s.cfg.PasswordHasher.Verify(password, hash)
}

// dummy returns a hash of a fixed throwaway password, made once with the
// configured hasher, to verify against when no real hash exists.
func (s *Service) dummy() string {
	s.dummyOnce.Do(func() {
		s.dummyHash, _ = s.cfg.PasswordHasher.Hash("authit-dummy-password")
	})
	return s.dummyHash
}
