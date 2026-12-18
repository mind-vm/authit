package user_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mind-vm/authit/audit"
	"github.com/mind-vm/authit/internal/pgtest"
	"github.com/mind-vm/authit/pgstore"
	"github.com/mind-vm/authit/sqlitestore"
	"github.com/mind-vm/authit/store"
	"github.com/mind-vm/authit/user"
)

// The operator verbs recover an account without anything from its holder.
func TestOperatorRecoversAnAccount(t *testing.T) {
	f := newLockoutFixture(t, user.Config{MaxFailedLoginAttempts: 3, FailedLoginWindow: time.Minute})
	ctx := context.Background()
	const email, password = "erin@example.com", "correct-horse-battery"
	uid, _ := enrollTOTP(t, f, email, password)

	if _, err := f.svc.AccountState(ctx, "00000000-0000-4000-8000-000000000000"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unknown account: got %v, want ErrNotFound", err)
	}

	// Throttle it and lock it.
	for range 3 {
		_, _ = f.svc.Authenticate(ctx, email, "wrong-horse-battery", "ua", "ip")
	}
	if err := f.lockouts.LockAccount(ctx, uid); err != nil {
		t.Fatal(err)
	}
	st, err := f.svc.AccountState(ctx, uid)
	if err != nil || !st.Locked || !st.Throttled || !st.TwoFactor {
		t.Fatalf("before recovery: %+v, %v; want locked, throttled, two-factor", st, err)
	}

	if err := f.svc.Unlock(ctx, "operator", uid); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if err := f.svc.ResetTwoFactor(ctx, "operator", uid); err != nil {
		t.Fatalf("ResetTwoFactor: %v", err)
	}
	if err := f.svc.ResetTwoFactor(ctx, "operator", uid); !errors.Is(err, user.ErrTwoFactorNotEnabled) {
		t.Fatalf("a second reset: got %v, want ErrTwoFactorNotEnabled", err)
	}
	st, _ = f.svc.AccountState(ctx, uid)
	if st.Locked || st.Throttled || st.TwoFactor {
		t.Fatalf("after recovery: %+v", st)
	}

	// The password alone now signs in, twice over.
	for range 2 {
		res, err := f.svc.Authenticate(ctx, email, password, "ua", "ip")
		if err != nil || res.Tokens == nil {
			t.Fatalf("sign-in after recovery: %+v, %v", res, err)
		}
	}
	n, err := f.svc.RevokeAllSessions(ctx, "operator", uid)
	if err != nil || n != 2 {
		t.Fatalf("RevokeAllSessions = %d, %v; want 2", n, err)
	}
	if sessions, _ := f.svc.ListSessions(ctx, uid, ""); len(sessions) != 0 {
		t.Fatalf("%d sessions survived", len(sessions))
	}

	f.emailer.lastResetToken = ""
	if err := f.svc.SendPasswordReset(ctx, uid); err != nil {
		t.Fatalf("SendPasswordReset: %v", err)
	}
	if f.emailer.lastResetToken == "" {
		t.Fatal("no reset link was mailed")
	}
}

// operatorStores builds a user.Stores over each shipped store, so SetPassword
// is checked against every implementation's session and user semantics.
func operatorStores(t *testing.T) map[string]func(t *testing.T) user.Stores {
	return map[string]func(t *testing.T) user.Stores{
		"memstore": func(t *testing.T) user.Stores {
			s, _ := freshStores()
			return s
		},
		"sqlitestore": func(t *testing.T) user.Stores {
			db, err := sqlitestore.Open(context.Background(), filepath.Join(t.TempDir(), "auth.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			return user.Stores{
				Users: db, RefreshTokens: db, PasswordResets: db, EmailVerifications: db,
				TOTP: db, PendingTwoFactor: db, Lockouts: db, Tx: db,
			}
		},
		"pgstore": func(t *testing.T) user.Stores {
			db := pgstore.New(pgtest.Pool(t, pgstore.Migrate))
			return user.Stores{
				Users: db, RefreshTokens: db, PasswordResets: db, EmailVerifications: db,
				TOTP: db, PendingTwoFactor: db, Lockouts: db, Tx: db,
			}
		},
	}
}

// SetPassword is the operator's reset: policy-checked, hashed with the
// configured hasher, every session ended, and the trail names the operator.
func TestOperatorSetPassword(t *testing.T) {
	for name, mk := range operatorStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			rec := &recordingAudit{}
			emailer := &capturingEmailer{}
			svc := serviceOver(t, mk(t), emailer, user.Config{AuditLogger: rec})
			const email, oldPW, newPW = "frank@example.com", "correct-horse-battery", "a-brand-new-passphrase"
			uid := registerCaptured(t, svc, emailer, email, oldPW)

			// Two live sessions.
			for range 2 {
				if _, err := svc.Authenticate(ctx, email, oldPW, "ua", "ip"); err != nil {
					t.Fatalf("sign-in: %v", err)
				}
			}

			if err := svc.SetPassword(ctx, "operator-1", "00000000-0000-4000-8000-000000000000", newPW); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("an unknown account: got %v, want ErrNotFound", err)
			}
			if err := svc.SetPassword(ctx, "operator-1", uid, "short"); !errors.Is(err, user.ErrWeakPassword) {
				t.Fatalf("a short password: got %v, want ErrWeakPassword", err)
			}
			// A rejected password changes nothing.
			if sessions, _ := svc.ListSessions(ctx, uid, ""); len(sessions) != 2 {
				t.Fatalf("%d sessions after a rejected password, want 2", len(sessions))
			}
			if rec.has(audit.EventUserPasswordSet) {
				t.Fatal("a rejected password was audited as set")
			}

			if err := svc.SetPassword(ctx, "operator-1", uid, newPW); err != nil {
				t.Fatalf("SetPassword: %v", err)
			}
			if _, err := svc.Authenticate(ctx, email, newPW, "ua", "ip"); err != nil {
				t.Fatalf("sign-in with the new password: %v", err)
			}
			if _, err := svc.Authenticate(ctx, email, oldPW, "ua", "ip"); !errors.Is(err, user.ErrInvalidCredentials) {
				t.Fatalf("sign-in with the old password: got %v, want ErrInvalidCredentials", err)
			}
			// Only the session of the sign-in just above is left.
			if sessions, _ := svc.ListSessions(ctx, uid, ""); len(sessions) != 1 {
				t.Fatalf("%d sessions after SetPassword and one sign-in, want 1", len(sessions))
			}

			var ev *audit.Event
			for i := range rec.events {
				if rec.events[i].Type == audit.EventUserPasswordSet {
					ev = &rec.events[i]
				}
			}
			if ev == nil {
				t.Fatal("no user.password.set event")
			}
			if ev.ActorID != "operator-1" || ev.TargetID != uid || ev.Email != email || ev.Result != audit.ResultSuccess {
				t.Fatalf("audit event %+v", *ev)
			}
		})
	}
}

// IssuePasswordResetToken hands the raw token to the operator: redeemable
// through ResetPassword, replacing earlier tokens, single use, audited
// without the token.
func TestOperatorIssuePasswordResetToken(t *testing.T) {
	for name, mk := range operatorStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			rec := &recordingAudit{}
			emailer := &capturingEmailer{}
			svc := serviceOver(t, mk(t), emailer, user.Config{AuditLogger: rec})
			const email, oldPW, newPW = "gina@example.com", "correct-horse-battery", "a-brand-new-passphrase"
			uid := registerCaptured(t, svc, emailer, email, oldPW)

			if _, err := svc.IssuePasswordResetToken(ctx, "operator-1", "00000000-0000-4000-8000-000000000000"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("an unknown account: got %v, want ErrNotFound", err)
			}

			first, err := svc.IssuePasswordResetToken(ctx, "operator-1", uid)
			if err != nil || first == "" {
				t.Fatalf("IssuePasswordResetToken: %q, %v", first, err)
			}
			second, err := svc.IssuePasswordResetToken(ctx, "operator-1", uid)
			if err != nil || second == first {
				t.Fatalf("second token %q (first %q), %v", second, first, err)
			}
			if err := svc.ValidatePasswordResetToken(ctx, first); !errors.Is(err, user.ErrInvalidToken) {
				t.Fatalf("the earlier token: got %v, want ErrInvalidToken", err)
			}
			if err := svc.ValidatePasswordResetToken(ctx, second); err != nil {
				t.Fatalf("the new token: %v", err)
			}

			if err := svc.ResetPassword(ctx, second, newPW); err != nil {
				t.Fatalf("ResetPassword: %v", err)
			}
			if _, err := svc.Authenticate(ctx, email, newPW, "ua", "ip"); err != nil {
				t.Fatalf("sign-in with the new password: %v", err)
			}
			if err := svc.ResetPassword(ctx, second, "yet-another-passphrase"); !errors.Is(err, user.ErrInvalidToken) {
				t.Fatalf("a second use: got %v, want ErrInvalidToken", err)
			}

			n := 0
			for _, ev := range rec.events {
				if ev.Type != audit.EventUserPasswordResetIssued {
					continue
				}
				n++
				if ev.ActorID != "operator-1" || ev.TargetID != uid || ev.Email != email || ev.Result != audit.ResultSuccess {
					t.Fatalf("audit event %+v", ev)
				}
				for _, v := range ev.Metadata {
					if v == first || v == second {
						t.Fatal("the token is in the audit event")
					}
				}
			}
			if n != 2 {
				t.Fatalf("%d issued events, want 2", n)
			}
		})
	}
}

// A token from IssuePasswordResetToken lives for OperatorResetTTL, not for
// PasswordResetTTL.
func TestOperatorResetTokenExpires(t *testing.T) {
	ctx := context.Background()
	emailer := &capturingEmailer{}
	st := operatorStores(t)
	for name, mk := range st {
		t.Run(name, func(t *testing.T) {
			svc := serviceOver(t, mk(t), emailer, user.Config{PasswordResetTTL: time.Hour, OperatorResetTTL: 50 * time.Millisecond})
			uid := registerCaptured(t, svc, emailer, "hal@example.com", "correct-horse-battery")
			tok, err := svc.IssuePasswordResetToken(ctx, "op", uid)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			if err := svc.ValidatePasswordResetToken(ctx, tok); !errors.Is(err, user.ErrInvalidToken) {
				t.Fatalf("an expired token: got %v, want ErrInvalidToken", err)
			}
		})
	}
}
