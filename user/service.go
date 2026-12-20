// Package user implements user registration, authentication, session
// management, password reset, email verification, and TOTP-based
// two-factor auth. It depends only on the store interfaces it needs (no
// concrete database) and on a jwt.Signer for token issuance.
package user

import (
	"errors"
	"sync"

	"github.com/mind-vm/authit/audit"
	authitjwt "github.com/mind-vm/authit/jwt"
	"github.com/mind-vm/authit/store"
)

// Stores groups the persistence ports the user package needs. A host
// application supplies concrete implementations (or reuses memstore).
type Stores struct {
	Users              store.UserStore
	RefreshTokens      store.RefreshTokenStore
	PasswordResets     store.PasswordResetStore
	EmailVerifications store.EmailVerificationStore
	TOTP               store.TOTPStore
	PendingTwoFactor   store.PendingTwoFactorStore
	Lockouts           store.LockoutStore
	// Tx is optional. Supplying it makes the flows that write more than
	// once atomic -- Refresh, VerifyTwoFactorLogin and ResetPassword. Nil
	// leaves them as a sequence of independent writes, which is what they
	// have always been. See store.TxRunner for the obligation it puts on
	// an implementation; it is not a formality.
	Tx store.TxRunner
	// Members is optional, and only SwitchTeam needs it: it is how a
	// session comes to act in a team, and how the membership behind that
	// is checked. With it set, Refresh and ValidateSession check again that
	// the user is still an active member of the session's team, and end
	// the session when not. Usually the same MemberStore team.Stores uses.
	Members store.MemberStore
}

// Service implements user auth flows.
type Service struct {
	stores  Stores
	signer  authitjwt.Signer
	emailer EmailSender
	audit   audit.Logger
	cfg     Config

	// dummyHash is verified against when a login names no account (or one
	// without a password hash), so that path costs the same KDF work as a
	// real one. Produced lazily with the configured hasher so its
	// parameters always match.
	dummyOnce sync.Once
	dummyHash string
}

// NewService constructs a Service. emailer may be nil, in which case
// NoopEmailSender is used (useful for tests or apps that deliver
// links out of band). Config.AuditLogger may be nil, in which case
// audit.NoopLogger is used.
func NewService(stores Stores, signer authitjwt.Signer, emailer EmailSender, cfg Config) (*Service, error) {
	if stores.Users == nil || stores.RefreshTokens == nil || stores.PasswordResets == nil ||
		stores.EmailVerifications == nil || stores.TOTP == nil || stores.PendingTwoFactor == nil ||
		stores.Lockouts == nil {
		return nil, errors.New("authit/user: all Stores fields are required")
	}
	if signer == nil {
		return nil, errors.New("authit/user: signer is required")
	}
	if emailer == nil {
		emailer = NoopEmailSender{}
	}
	auditLogger := cfg.AuditLogger
	if auditLogger == nil {
		auditLogger = audit.NoopLogger{}
	}
	return &Service{stores: stores, signer: signer, emailer: emailer, audit: auditLogger, cfg: cfg.withDefaults()}, nil
}
