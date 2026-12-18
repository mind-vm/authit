package superuser_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	authitcrypto "github.com/mind-vm/authit/crypto"
	"github.com/mind-vm/authit/memstore"
	"github.com/mind-vm/authit/superuser"
)

type countingHasher struct {
	authitcrypto.Hasher
	verifies atomic.Int32
}

func (h *countingHasher) Verify(password, hash string) bool {
	h.verifies.Add(1)
	return h.Hasher.Verify(password, hash)
}

func TestAuthenticateUnknownEmailStillVerifiesHash(t *testing.T) {
	h := &countingHasher{Hasher: authitcrypto.DefaultHasher()}
	stores := superuser.Stores{
		Superusers:    memstore.NewSuperuserStore(),
		RefreshTokens: memstore.NewSuperuserRefreshTokenStore(),
		Lockouts:      memstore.NewLockoutStore(),
	}
	svc, err := superuser.NewService(stores, newSigner(t), superuser.Config{MaxFailedLoginAttempts: 3, PasswordHasher: h})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	_, err = svc.Authenticate(context.Background(), "nobody@example.com", "whatever-password", "ua", "1.2.3.4")
	if !errors.Is(err, superuser.ErrInvalidCredentials) {
		t.Fatalf("got %v, want ErrInvalidCredentials", err)
	}
	if got := h.verifies.Load(); got != 1 {
		t.Fatalf("Verify called %d times, want 1", got)
	}
}
