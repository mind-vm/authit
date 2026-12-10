// Command zitadel shows sign-in with Zitadel roles and back-channel logout.
// It needs a Zitadel client; it only compiles and wires, it keeps users in memory.
//
//	ISSUER=https://idp.example.com CLIENT_ID=... CLIENT_SECRET=... PROJECT_ID=... go run ./examples/zitadel
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/mind-vm/authit/memstore"
	"github.com/mind-vm/authit/oidc"
)

func main() {
	ctx := context.Background()
	issuer, id, secret := os.Getenv("ISSUER"), os.Getenv("CLIENT_ID"), os.Getenv("CLIENT_SECRET")
	redirect := "http://localhost:8080/callback"

	p, err := oidc.Zitadel(ctx, issuer, id, secret, oidc.ZitadelConfig{
		ProjectID: os.Getenv("PROJECT_ID"), RequireRole: true, AllowLoopbackHTTP: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	svc, err := oidc.NewService(oidc.Stores{Users: memstore.NewUserStore(), Accounts: memstore.NewAccountStore()},
		[]oidc.Provider{p}, oidc.Config{})
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := oidc.NewLogoutVerifier(ctx, oidc.LogoutConfig{Issuer: issuer, ClientID: id, AllowLoopbackHTTP: true})
	if err != nil {
		log.Fatal(err)
	}

	var mu sync.Mutex
	var state, verifierCode string // one browser only: this is an example
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		a, err := svc.Begin(r.Context(), "zitadel", redirect)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		mu.Lock()
		state, verifierCode = a.State, a.CodeVerifier
		mu.Unlock()
		http.Redirect(w, r, a.URL, http.StatusFound)
	})
	http.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st, cv := state, verifierCode
		mu.Unlock()
		res, err := svc.Complete(r.Context(), "zitadel", redirect, oidc.Callback{
			Code: r.FormValue("code"), State: r.FormValue("state"), ExpectedState: st, CodeVerifier: cv})
		if errors.Is(err, oidc.ErrNoRole) {
			http.Error(w, "ask your administrator for access", http.StatusForbidden)
			return
		} else if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		// Mapping roles to rights is the application's job.
		fmt.Fprintf(w, "hello %s, roles %v, organization %s\n", res.User.Email, res.Identity.RoleNames(), res.Identity.OrgName)
	})
	http.Handle("POST /backchannel-logout", verifier.Handler(func(_ context.Context, ev oidc.LogoutEvent) error {
		log.Printf("end sessions of sub=%q sid=%q", ev.Subject, ev.SessionID)
		return nil
	}))
	log.Fatal(http.ListenAndServe("localhost:8080", nil))
}
