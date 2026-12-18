package user

import (
	"context"
	"errors"
	"time"

	"github.com/mind-vm/authit/audit"
	authitcrypto "github.com/mind-vm/authit/crypto"
	"github.com/mind-vm/authit/ratelimit"
	"github.com/mind-vm/authit/store"
)

// Register creates a new user with the given email/password. The password
// is hashed before storage; the plaintext never leaves this call.
func (s *Service) Register(ctx context.Context, email, password string) (store.User, error) {
	email = store.NormalizeEmail(email)
	if err := s.cfg.PasswordValidator(ctx, email, password); err != nil {
		return store.User{}, err
	}
	if err := s.cfg.Hooks.beforeRegister(ctx, email); err != nil {
		return store.User{}, err
	}
	if _, err := s.stores.Users.GetUserByEmail(ctx, email); err == nil {
		return store.User{}, ErrEmailTaken
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.User{}, err
	}

	hash, err := s.cfg.PasswordHasher.Hash(password)
	if err != nil {
		return store.User{}, err
	}

	id, err := authitcrypto.NewID()
	if err != nil {
		return store.User{}, err
	}

	now := time.Now()
	u := &store.User{
		ID:           id,
		Email:        email,
		PasswordHash: hash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	// The insert and the hook share a transaction when both a TxRunner and
	// an AfterRegister hook are configured, so a host that provisions
	// something there can refuse and leave no account behind. With no
	// hook, this is a single insert and needs no transaction.
	if err := s.txIf(ctx, s.cfg.Hooks.AfterRegister != nil, func(ctx context.Context) error {
		if err := s.stores.Users.CreateUser(ctx, u); err != nil {
			return err
		}
		return s.cfg.Hooks.afterRegister(ctx, *u)
	}); err != nil {
		return store.User{}, err
	}
	s.audit.Log(ctx, audit.Event{Type: audit.EventUserRegistered, Result: audit.ResultSuccess, ActorID: u.ID, Email: u.Email})
	return *u, nil
}

// Authenticate verifies email/password and, if the account has no 2FA
// enabled, issues a token pair. If 2FA is enabled, it returns a pending
// two-factor token instead — call VerifyTwoFactorLogin to complete login.
//
// Under the default Config.EmailVerification (EmailVerificationRequired) an
// account whose address is unverified is refused with ErrEmailNotVerified;
// see EmailVerificationPolicy for when to relax that.
func (s *Service) Authenticate(ctx context.Context, email, password, userAgent, ipAddress string) (AuthResult, error) {
	// Normalised once, here, so that the account lookup and the
	// failed-login counter -- which is keyed by email -- agree. If they
	// disagreed, varying the case would reset the throttle.
	email = store.NormalizeEmail(email)

	// Consulted before anything expensive happens. The lockout below is
	// account-scoped and only bites after several failures; this bites
	// first and is scoped to the source address too, which is what keeps
	// an attacker from making the server run Argon2id thousands of times.
	if err := ratelimit.AllowEach(ctx, s.cfg.RateLimiter, "login:ip:"+ipAddress, "login:email:"+email); err != nil {
		s.auditRateLimited(ctx, audit.EventUserLoginFailed, "", email, userAgent, ipAddress)
		return AuthResult{}, err
	}

	locked, u, err := s.checkLockoutAndFetchUser(ctx, email)
	if err != nil {
		return AuthResult{}, err
	}
	if locked {
		// u may be nil here: the temporary lockout is keyed by email and
		// is deliberately evaluated before the account is known to exist,
		// so that an unknown address and a locked one behave identically.
		actorID := ""
		if u != nil {
			actorID = u.ID
		}
		s.audit.Log(ctx, audit.Event{
			Type: audit.EventUserLoginLocked, Result: audit.ResultDenied,
			ActorID: actorID, Email: email, UserAgent: userAgent, IPAddress: ipAddress,
		})
		return AuthResult{}, ErrAccountLocked
	}
	// After the rate limit and the lockout, so a hook cannot be used to
	// bypass either, and before the hash comparison, so refusing here
	// costs no KDF work.
	if err := s.cfg.Hooks.beforeAuthenticate(ctx, email); err != nil {
		return AuthResult{}, err
	}

	if !s.verifyLoginPassword(password, u) {
		s.recordFailedLogin(ctx, email, ipAddress)
		actorID := ""
		if u != nil {
			actorID = u.ID
		}
		s.audit.Log(ctx, audit.Event{
			Type: audit.EventUserLoginFailed, Result: audit.ResultFailure,
			ActorID: actorID, Email: email, UserAgent: userAgent, IPAddress: ipAddress,
		})
		return AuthResult{}, ErrInvalidCredentials
	}
	// The password is correct, so this is the one moment the plaintext is
	// available to upgrade a hash written by an older or weaker algorithm.
	// Done before the email-verification and 2FA gates deliberately: those
	// can reject the login, but the password itself was still proven.
	s.rehashIfNeeded(ctx, u, password)

	if s.cfg.EmailVerification == EmailVerificationRequired && !u.EmailVerified {
		s.audit.Log(ctx, audit.Event{
			Type: audit.EventUserLoginFailed, Result: audit.ResultDenied,
			ActorID: u.ID, Email: email, UserAgent: userAgent, IPAddress: ipAddress,
			Metadata: map[string]any{"reason": "email_not_verified"},
		})
		return AuthResult{}, ErrEmailNotVerified
	}
	totpSettings, err := s.stores.TOTP.GetTOTPSettingsByUserID(ctx, u.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return AuthResult{}, err
	}
	if totpSettings != nil && totpSettings.Enabled {
		pendingToken, err := s.createPendingTwoFactorSession(ctx, u.ID)
		if err != nil {
			return AuthResult{}, err
		}
		return AuthResult{User: *u, RequiresTwoFactor: true, PendingTwoFactorToken: pendingToken}, nil
	}

	// The failed-attempt counter is cleared here, and in
	// VerifyTwoFactorLogin -- but NOT after the password step alone. A
	// correct password that still owes a second factor must not reset the
	// counter, or an attacker holding the password would get unlimited
	// guesses at the second factor.
	_ = s.stores.Lockouts.ClearFailedLoginAttempts(ctx, email)

	// This is a completed login -- no second factor is owed -- so the
	// session and the hook go in together. AfterAuthenticate is reached
	// here and in VerifyTwoFactorLogin, and nowhere else: a login that
	// stopped at the password step has not succeeded.
	var tokens TokenPair
	if err := s.txIf(ctx, s.cfg.Hooks.AfterAuthenticate != nil, func(ctx context.Context) error {
		var err error
		tokens, err = s.issueTokenPair(ctx, u.ID, u.Email, userAgent, ipAddress)
		if err != nil {
			return err
		}
		return s.cfg.Hooks.afterAuthenticate(ctx, *u)
	}); err != nil {
		return AuthResult{}, err
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventUserLoginSucceeded, Result: audit.ResultSuccess,
		ActorID: u.ID, Email: u.Email, UserAgent: userAgent, IPAddress: ipAddress,
	})
	return AuthResult{User: *u, Tokens: &tokens}, nil
}

// auditRateLimited records a refusal. It is a denial, not a credential
// failure, so it is logged as one -- an operator reading the trail should
// be able to tell "wrong password" from "too many attempts".
func (s *Service) auditRateLimited(ctx context.Context, t audit.EventType, actorID, email, userAgent, ipAddress string) {
	s.audit.Log(ctx, audit.Event{
		Type: t, Result: audit.ResultDenied, ActorID: actorID, Email: email,
		UserAgent: userAgent, IPAddress: ipAddress,
		Metadata: map[string]any{"reason": "rate_limited"},
	})
}

// throttled reports whether email is currently in temporary lockout:
// MaxFailedLoginAttempts or more failures inside FailedLoginWindow.
//
// The lockout is *derived* from the attempts table rather than stored as a
// flag, which is what makes it self-healing -- it lifts on its own as the
// recorded attempts age out of the window, with nothing to unlock and no
// expiry column to keep. store.LockoutStore's LockAccount/UnlockAccount are
// a separate, operator-driven concern and are no longer reached by a failed
// login; see their documentation.
//
// It is keyed by email, not user ID, precisely so it can be evaluated
// before the account is known to exist.
func (s *Service) throttled(ctx context.Context, email string) (bool, error) {
	count, err := s.stores.Lockouts.CountRecentFailedLoginAttempts(ctx, email, time.Now().Add(-s.cfg.FailedLoginWindow))
	if err != nil {
		return false, err
	}
	return count >= s.cfg.MaxFailedLoginAttempts, nil
}

// verifyLoginPassword reports whether password is u's password. When there
// is nothing to compare against -- no account, or one with no password hash
// such as an OIDC-only account -- it still runs the hasher against a dummy
// hash and returns false, so an unknown address costs the same KDF work as a
// wrong password and the response time does not reveal which addresses
// exist.
func (s *Service) verifyLoginPassword(password string, u *store.User) bool {
	if u == nil || u.PasswordHash == "" {
		s.cfg.PasswordHasher.Verify(password, s.dummy())
		return false
	}
	return s.cfg.PasswordHasher.Verify(password, u.PasswordHash)
}

// dummy returns a hash of a fixed throwaway password, made once with the
// configured hasher so Verify against it costs what a real verification
// costs.
func (s *Service) dummy() string {
	s.dummyOnce.Do(func() {
		s.dummyHash, _ = s.cfg.PasswordHasher.Hash("authit-dummy-password")
	})
	return s.dummyHash
}

// checkLockoutAndFetchUser looks up the user without leaking, via error
// shape, whether the email exists: it checks the temporary lockout by email
// *before* the user lookup, so an unknown address takes the same path as a
// known one, and returns a nil user (not an error) if the account doesn't
// exist. Timing is only equalised by the caller, which must verify a dummy
// hash for a nil user (see verifyLoginPassword); this function itself only
// does the cheap lookups.
func (s *Service) checkLockoutAndFetchUser(ctx context.Context, email string) (locked bool, u *store.User, err error) {
	locked, err = s.throttled(ctx, email)
	if err != nil {
		return false, nil, err
	}

	u, err = s.stores.Users.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return locked, nil, nil
		}
		return false, nil, err
	}
	if locked {
		return true, u, nil
	}
	// Not throttled, but an operator may still have locked the account
	// administratively.
	locked, err = s.stores.Lockouts.IsAccountLocked(ctx, u.ID)
	if err != nil {
		return false, nil, err
	}
	return locked, u, nil
}

// recordFailedLogin records one failed attempt against email. It no longer
// locks the account: a permanent, remotely-triggerable lock let anyone who
// knew an address disable it with a handful of wrong passwords. The
// temporary lockout that replaces it is computed by throttled.
func (s *Service) recordFailedLogin(ctx context.Context, email, ipAddress string) {
	id, err := authitcrypto.NewID()
	if err != nil {
		return
	}
	_ = s.stores.Lockouts.RecordFailedLoginAttempt(ctx, &store.FailedLoginAttempt{
		ID: id, Email: email, IPAddress: ipAddress, CreatedAt: time.Now(),
	})
}

// errTokenSpent is how Refresh's transaction reports that a concurrent
// request consumed the token first. It never leaves the package.
var errTokenSpent = errors.New("authit/user: refresh token already spent")

// revokeFamilyOnReuse handles a replayed refresh token: it revokes every
// refresh token the principal holds and records the event.
//
// The caller still returns ErrInvalidToken, the same error a garbage token
// gets. Reporting reuse distinctly would tell an attacker holding a stolen
// token that it was genuine and had already been spent, which is precisely
// the thing worth not confirming.
//
// Revocation is best-effort in the sense that its failure is recorded and
// does not change the returned error -- the request is being refused
// either way.
func (s *Service) revokeFamilyOnReuse(ctx context.Context, t *store.RefreshToken, userAgent, ipAddress string) {
	result := audit.ResultSuccess
	if err := s.stores.RefreshTokens.RevokeAllUserRefreshTokens(ctx, t.UserID); err != nil {
		result = audit.ResultFailure
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventUserTokenReuse, Result: result, ActorID: t.UserID,
		UserAgent: userAgent, IPAddress: ipAddress,
		Metadata: map[string]any{"refresh_token_id": t.ID},
	})
}

// rehashIfNeeded re-hashes u's password with the configured hasher when the
// stored hash is weaker than current settings, so a corpus migrates itself
// as users log in. Best-effort: a failure here must never fail a login that
// has otherwise succeeded, since the stored hash remains valid either way.
func (s *Service) rehashIfNeeded(ctx context.Context, u *store.User, password string) {
	if !s.cfg.PasswordHasher.NeedsRehash(u.PasswordHash) {
		return
	}
	hash, err := s.cfg.PasswordHasher.Hash(password)
	if err != nil {
		return
	}
	u.PasswordHash = hash
	u.UpdatedAt = time.Now()
	_ = s.stores.Users.UpdateUser(ctx, u)
}

// Refresh exchanges a valid, unrevoked refresh token for a new token pair,
// rotating the refresh token (the old one is revoked).
func (s *Service) Refresh(ctx context.Context, refreshToken, userAgent, ipAddress string) (TokenPair, error) {
	if s.cfg.SessionMode == SessionModeOpaque {
		// Refused rather than quietly rotating. In opaque mode the session
		// token is the credential; rotating it on every refresh would
		// invalidate the token the caller is still using, and rotating it
		// on demand is a facility nothing needs. A caller reaching here has
		// wired a JWT-mode flow against an opaque-mode service, and should
		// find out now.
		return TokenPair{}, ErrWrongSessionMode
	}
	hash := authitcrypto.HashToken(refreshToken)
	t, err := s.stores.RefreshTokens.GetRefreshTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return TokenPair{}, ErrInvalidToken
		}
		return TokenPair{}, err
	}
	if time.Now().After(t.ExpiresAt) {
		return TokenPair{}, ErrInvalidToken
	}
	// A session acting in a team the user has since left, or been
	// deactivated in, is over: renewing it would hand out claims naming a
	// team the user may no longer act in. This comes before reuse
	// detection because team.Service revokes such sessions itself, and the
	// client presenting one afterwards is not evidence of a stolen token;
	// treating it as one would end the user's sessions in every other team.
	if err := s.requireActiveMembership(ctx, t); err != nil {
		return TokenPair{}, err
	}
	if t.RevokedAt != nil {
		// A revoked but unexpired token was just presented. Refresh
		// rotates -- it revokes the token it consumes -- so the legitimate
		// holder never has a reason to send this one again. Somebody has a
		// copy of a token somebody else already spent, and there is no way
		// to tell from here which of the two is the attacker. Revoking the
		// whole family ends both sessions and forces a fresh login, which
		// only the party who knows the password can complete.
		//
		// This also fires when a token revoked by Logout is replayed, which
		// is harmless (that session is already over) but will show up in
		// the audit trail -- it is worth knowing about either way.
		s.revokeFamilyOnReuse(ctx, t, userAgent, ipAddress)
		return TokenPair{}, ErrInvalidToken
	}
	u, err := s.stores.Users.GetUserByID(ctx, t.UserID)
	if err != nil {
		return TokenPair{}, err
	}

	// Rotation is two writes -- revoke the old, create the new -- and a
	// crash between them logs the user out of a session they were in the
	// middle of renewing. Note that the reuse handling above is
	// deliberately outside this: it must commit even though the call goes
	// on to return an error, and rolling it back would undo the revocation
	// that is the entire response to a stolen token.
	//
	// The revoke is a compare-and-set, and it is what makes the token single
	// use: the RevokedAt check above read the token before this request
	// held anything, so concurrent requests presenting one token all get
	// past it. Only one of them consumes the token; the others have
	// presented a token somebody else just spent, which is reuse.
	var tokens TokenPair
	err = store.RunInTx(ctx, s.stores.Tx, func(ctx context.Context) error {
		consumed, err := s.stores.RefreshTokens.ConsumeRefreshToken(ctx, t.ID)
		if err != nil {
			return err
		}
		if !consumed {
			return errTokenSpent
		}
		tokens, err = s.issueSession(ctx, u.ID, u.Email, t.TeamID, userAgent, ipAddress)
		return err
	})
	if errors.Is(err, errTokenSpent) {
		s.revokeFamilyOnReuse(ctx, t, userAgent, ipAddress)
		return TokenPair{}, ErrInvalidToken
	}
	if err != nil {
		return TokenPair{}, err
	}

	// Audit outside the transaction: a TxRunner is permitted to retry fn,
	// and an event recorded from inside would then be recorded twice --
	// or, on rollback, recorded for something that never happened.
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventUserTokenRefreshed, Result: audit.ResultSuccess,
		ActorID: u.ID, Email: u.Email, UserAgent: userAgent, IPAddress: ipAddress,
	})
	return tokens, nil
}

// Logout revokes a single refresh token. It is idempotent: revoking an
// already-revoked or unknown token is not an error.
func (s *Service) Logout(ctx context.Context, refreshToken string) error {
	hash := authitcrypto.HashToken(refreshToken)
	t, err := s.stores.RefreshTokens.GetRefreshTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if err := s.stores.RefreshTokens.RevokeRefreshToken(ctx, t.ID); err != nil {
		return err
	}
	s.audit.Log(ctx, audit.Event{Type: audit.EventUserLogout, Result: audit.ResultSuccess, ActorID: t.UserID})
	return nil
}

func (s *Service) issueTokenPair(ctx context.Context, userID, email, userAgent, ipAddress string) (TokenPair, error) {
	return s.issueSession(ctx, userID, email, nil, userAgent, ipAddress)
}

// issueSession is issueTokenPair for a session acting in teamID, nil for
// none.
func (s *Service) issueSession(ctx context.Context, userID, email string, teamID *string, userAgent, ipAddress string) (TokenPair, error) {
	rawRefresh, refreshHash, err := authitcrypto.GenerateOpaqueToken()
	if err != nil {
		return TokenPair{}, err
	}
	id, err := authitcrypto.NewID()
	if err != nil {
		return TokenPair{}, err
	}
	now := time.Now()
	rt := &store.RefreshToken{
		ID:        id,
		UserID:    userID,
		TokenHash: refreshHash,
		ExpiresAt: now.Add(s.cfg.RefreshTokenTTL),
		UserAgent: userAgent,
		IPAddress: ipAddress,
		TeamID:    teamID,
		CreatedAt: now,
	}
	if err := s.stores.RefreshTokens.CreateRefreshToken(ctx, rt); err != nil {
		return TokenPair{}, err
	}

	if s.cfg.SessionMode == SessionModeOpaque {
		// One credential. The row just written is the session, and the
		// token that names it is what the caller carries -- there is
		// nothing to exchange it for, so RefreshToken stays empty rather
		// than repeating it under a second name.
		return TokenPair{AccessToken: rawRefresh, ExpiresAt: rt.ExpiresAt}, nil
	}

	expiresAt := now.Add(s.cfg.AccessTokenTTL)
	access, err := s.signer.Generate(newAccessClaims(userID, email, teamID, expiresAt))
	if err != nil {
		return TokenPair{}, err
	}
	return TokenPair{AccessToken: access, RefreshToken: rawRefresh, ExpiresAt: expiresAt}, nil
}
