package user_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	authitcrypto "github.com/mind-vm/authit/crypto"
	"github.com/mind-vm/authit/store"
	"github.com/mind-vm/authit/user"
)

// countingHasher counts Verify calls so a test can prove that a login for an
// unknown account still does the KDF work of a real one.
type countingHasher struct {
	authitcrypto.Hasher
	verifies atomic.Int32
}

func (h *countingHasher) Verify(password, hash string) bool {
	h.verifies.Add(1)
	return h.Hasher.Verify(password, hash)
}

func TestAuthenticateUnknownEmailStillVerifiesHash(t *testing.T) {
	ctx := context.Background()
	h := &countingHasher{Hasher: authitcrypto.BcryptHasher{Cost: 4}}
	stores, users := freshStores()
	svc := serviceOver(t, stores, &capturingEmailer{}, user.Config{PasswordHasher: h})

	_, err := svc.Authenticate(ctx, "nobody@example.com", "whatever-password", "ua", "1.2.3.4")
	if !errors.Is(err, user.ErrInvalidCredentials) {
		t.Fatalf("unknown email: got %v, want ErrInvalidCredentials", err)
	}
	if got := h.verifies.Load(); got != 1 {
		t.Fatalf("unknown email: Verify called %d times, want 1", got)
	}

	// An account without a password hash (e.g. OIDC-only) behaves alike.
	if err := users.CreateUser(ctx, &store.User{ID: "u1", Email: "oidc@example.com"}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	h.verifies.Store(0)
	_, err = svc.Authenticate(ctx, "oidc@example.com", "whatever-password", "ua", "1.2.3.4")
	if !errors.Is(err, user.ErrInvalidCredentials) {
		t.Fatalf("no-hash account: got %v, want ErrInvalidCredentials", err)
	}
	if got := h.verifies.Load(); got != 1 {
		t.Fatalf("no-hash account: Verify called %d times, want 1", got)
	}
}
