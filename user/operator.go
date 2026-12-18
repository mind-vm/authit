package user

import (
	"context"
	"errors"
	"time"

	"github.com/mind-vm/authit/audit"
	authitcrypto "github.com/mind-vm/authit/crypto"
	"github.com/mind-vm/authit/store"
)

// What an operator does to someone else's account, for the support cases a
// person cannot solve alone: locked out, lost their authenticator, signed in
// somewhere they should not be. Each takes the operator's id so the host's
// trail names who did it, and none needs anything from the account holder.

// AccountState is what an operator sees of one account.
type AccountState struct {
	Email         string
	EmailVerified bool
	// Locked is an explicit lock (store.LockoutStore.LockAccount).
	Locked bool
	// Throttled is the temporary lockout derived from recent failures.
	Throttled bool
	TwoFactor bool
}

// AccountState reports userID's state. An id with no account is
// store.ErrNotFound.
func (s *Service) AccountState(ctx context.Context, userID string) (AccountState, error) {
	u, err := s.stores.Users.GetUserByID(ctx, userID)
	if err != nil {
		return AccountState{}, err
	}
	locked, err := s.stores.Lockouts.IsAccountLocked(ctx, u.ID)
	if err != nil {
		return AccountState{}, err
	}
	throttled, err := s.throttled(ctx, u.Email)
	if err != nil {
		return AccountState{}, err
	}
	twoFactor, err := s.TwoFactorStatus(ctx, u.ID)
	if err != nil {
		return AccountState{}, err
	}
	return AccountState{
		Email: u.Email, EmailVerified: u.EmailVerified, Locked: locked, Throttled: throttled,
		TwoFactor: twoFactor.Enabled,
	}, nil
}

// Unlock lifts both kinds of lockout: the explicit lock and the failure
// count the temporary one is derived from.
func (s *Service) Unlock(ctx context.Context, operatorID, userID string) error {
	u, err := s.stores.Users.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if err := s.stores.Lockouts.UnlockAccount(ctx, u.ID); err != nil {
		return err
	}
	if err := s.stores.Lockouts.ClearFailedLoginAttempts(ctx, u.Email); err != nil {
		return err
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventUserUnlocked, Result: audit.ResultSuccess, ActorID: operatorID, TargetID: u.ID, Email: u.Email,
	})
	return nil
}

// ResetTwoFactor removes the account's second factor without a code, for
// someone who lost both the app and the backup codes. The next sign-in is
// by password alone, so pair it with RevokeAllSessions when the account may
// be compromised.
func (s *Service) ResetTwoFactor(ctx context.Context, operatorID, userID string) error {
	u, err := s.stores.Users.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if _, err := s.stores.TOTP.GetTOTPSettingsByUserID(ctx, u.ID); errors.Is(err, store.ErrNotFound) {
		return ErrTwoFactorNotEnabled
	} else if err != nil {
		return err
	}
	if err := s.stores.TOTP.DeleteTOTPSettings(ctx, u.ID); err != nil {
		return err
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventUserTwoFactorDisabled, Result: audit.ResultSuccess, ActorID: operatorID, TargetID: u.ID, Email: u.Email,
		Metadata: map[string]any{"by": "operator"},
	})
	return nil
}

// RevokeAllSessions ends every session the account has and reports how
// many. Access tokens already issued live out their TTL.
func (s *Service) RevokeAllSessions(ctx context.Context, operatorID, userID string) (int, error) {
	tokens, err := s.stores.RefreshTokens.ListActiveRefreshTokens(ctx, userID)
	if err != nil {
		return 0, err
	}
	for _, t := range tokens {
		if err := s.stores.RefreshTokens.RevokeRefreshToken(ctx, t.ID); err != nil {
			return 0, err
		}
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventUserSessionRevoked, Result: audit.ResultSuccess, ActorID: operatorID, TargetID: userID,
		Metadata: map[string]any{"by": "operator", "count": len(tokens)},
	})
	return len(tokens), nil
}

// SetPassword replaces the account's password without the old one, for an
// operator who provisions or recovers an account and hands the new password
// over out of band. The new password must pass Config.PasswordValidator and
// is hashed with Config.PasswordHasher. Every session and refresh token the
// account has is ended, and the audit event names operatorID. An id with no
// account is store.ErrNotFound; a rejected password changes nothing.
func (s *Service) SetPassword(ctx context.Context, operatorID, userID, newPassword string) error {
	u, err := s.stores.Users.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if err := s.cfg.PasswordValidator(ctx, u.Email, newPassword); err != nil {
		return err
	}
	hash, err := s.cfg.PasswordHasher.Hash(newPassword)
	if err != nil {
		return err
	}
	u.PasswordHash = hash
	u.UpdatedAt = time.Now()
	// The new password and the end of the old sessions land together: a
	// password reset that leaves the old sessions alive defeats its purpose.
	err = store.RunInTx(ctx, s.stores.Tx, func(ctx context.Context) error {
		if err := s.stores.Users.UpdateUser(ctx, u); err != nil {
			return err
		}
		if err := s.stores.RefreshTokens.RevokeAllUserRefreshTokens(ctx, u.ID); err != nil {
			return err
		}
		return s.cfg.Hooks.afterPasswordChange(ctx, *u)
	})
	if err != nil {
		return err
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventUserPasswordSet, Result: audit.ResultSuccess, ActorID: operatorID, TargetID: u.ID, Email: u.Email,
		Metadata: map[string]any{"by": "operator"},
	})
	return nil
}

// SendPasswordReset mails the account holder a reset link through the
// host's EmailSender, as if they had asked. The operator never sees the
// link, so a reset never passes through anyone but the owner of the inbox.
func (s *Service) SendPasswordReset(ctx context.Context, userID string) error {
	u, err := s.stores.Users.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	return s.RequestPasswordReset(ctx, u.Email)
}

// IssuePasswordResetToken creates a password reset token for userID exactly
// as RequestPasswordReset does (same store, same hashing, earlier
// outstanding tokens of the account are deleted) but returns the raw token
// instead of emailing it, for a hand-over link without email: invitations
// where no mail is sent, or a reset the operator passes on in person. The
// token is valid for Config.OperatorResetTTL and is redeemed with
// ValidatePasswordResetToken and ResetPassword. Whoever holds the token can
// set the password, so the operator must hand it only to the account holder.
// The audit event (audit.EventUserPasswordResetIssued) names operatorID and
// the account, never the token. An id with no account is store.ErrNotFound.
func (s *Service) IssuePasswordResetToken(ctx context.Context, operatorID, userID string) (string, error) {
	u, err := s.stores.Users.GetUserByID(ctx, userID)
	if err != nil {
		return "", err
	}
	raw, hash, err := authitcrypto.GenerateOpaqueToken()
	if err != nil {
		return "", err
	}
	id, err := authitcrypto.NewID()
	if err != nil {
		return "", err
	}
	now := time.Now()
	err = store.RunInTx(ctx, s.stores.Tx, func(ctx context.Context) error {
		if err := s.stores.PasswordResets.DeleteUserPasswordResetTokens(ctx, u.ID); err != nil {
			return err
		}
		return s.stores.PasswordResets.CreatePasswordResetToken(ctx, &store.PasswordResetToken{
			ID: id, UserID: u.ID, TokenHash: hash, ExpiresAt: now.Add(s.cfg.OperatorResetTTL), CreatedAt: now,
		})
	})
	if err != nil {
		return "", err
	}
	s.audit.Log(ctx, audit.Event{
		Type: audit.EventUserPasswordResetIssued, Result: audit.ResultSuccess, ActorID: operatorID, TargetID: u.ID, Email: u.Email,
		Metadata: map[string]any{"by": "operator"},
	})
	return raw, nil
}
