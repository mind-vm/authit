package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"

	"github.com/mind-vm/authit/memstore"
	"github.com/mind-vm/authit/oidc"
)

// fakeZitadel is an IdP with discovery, a JWKS, token and userinfo endpoints.
type fakeZitadel struct {
	srv      *httptest.Server
	userinfo map[string]any
	keys     map[string]*rsa.PrivateKey // kid -> key, served at /jwks
	jwksHits atomic.Int32
	issuer   string // what discovery claims, defaults to the server URL
}

func b64(i *big.Int) string { return base64.RawURLEncoding.EncodeToString(i.Bytes()) }

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newFakeZitadel(t *testing.T, userinfo map[string]any) *fakeZitadel {
	t.Helper()
	f := &fakeZitadel{userinfo: userinfo, keys: map[string]*rsa.PrivateKey{"k1": newKey(t)}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		iss := f.issuer
		if iss == "" {
			iss = f.srv.URL
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": iss, "authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint": f.srv.URL + "/token", "userinfo_endpoint": f.srv.URL + "/userinfo",
			"jwks_uri": f.srv.URL + "/jwks", "end_session_endpoint": f.srv.URL + "/oidc/v1/end_session",
		})
	})
	mux.HandleFunc("/authorize", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600,
			"id_token": "raw.id.token"})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(f.userinfo)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		f.jwksHits.Add(1)
		var ks []map[string]string
		for kid, k := range f.keys {
			ks = append(ks, map[string]string{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
				"n": b64(k.N), "e": b64(big.NewInt(int64(k.E)))})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": ks})
	})
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func zitadelUserinfo(orgID string, roles map[string]map[string]string) map[string]any {
	m := map[string]any{
		"sub": "u1", "email": "a@example.com", "email_verified": true, "name": "Alice",
		"urn:zitadel:iam:user:resourceowner:id":   orgID,
		"urn:zitadel:iam:user:resourceowner:name": "Acme",
	}
	if roles != nil {
		m["urn:zitadel:iam:org:project:roles"] = roles
	}
	return m
}

func signInZitadel(t *testing.T, f *fakeZitadel, cfg oidc.ZitadelConfig) (oidc.Result, *url.URL, error) {
	t.Helper()
	ctx := context.Background()
	cfg.HTTPClient = f.srv.Client()
	p, err := oidc.Zitadel(ctx, f.srv.URL, "cid", "sec", cfg)
	if err != nil {
		t.Fatalf("Zitadel: %v", err)
	}
	svc, err := oidc.NewService(oidc.Stores{Users: memstore.NewUserStore(), Accounts: memstore.NewAccountStore()},
		[]oidc.Provider{p}, oidc.Config{HTTPClient: f.srv.Client()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	auth, err := svc.Begin(ctx, "zitadel", "https://app.example.com/cb")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(auth.URL)
	res, err := svc.Complete(ctx, "zitadel", "https://app.example.com/cb", oidc.Callback{
		Code: "c", State: auth.State, ExpectedState: auth.State, CodeVerifier: auth.CodeVerifier})
	return res, u, err
}

func TestZitadelPlainHasNoProjectScopes(t *testing.T) {
	f := newFakeZitadel(t, zitadelUserinfo("o1", nil))
	res, u, err := signInZitadel(t, f, oidc.ZitadelConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u.String(), f.srv.URL+"/authorize") {
		t.Fatalf("auth url %s not from discovery", u)
	}
	sc := u.Query().Get("scope")
	if strings.Contains(sc, ":aud") || strings.Contains(sc, "projects:roles") {
		t.Fatalf("scopes without ProjectID: %q", sc)
	}
	if res.Identity.OrgID != "o1" || res.Identity.OrgName != "Acme" || len(res.Identity.Roles) != 0 {
		t.Fatalf("identity: %+v", res.Identity)
	}
}

func TestZitadelProjectScopesAndRoles(t *testing.T) {
	roles := map[string]map[string]string{
		"admin":  {"o1": "acme.example.com"},
		"member": {"o1": "acme.example.com", "o2": "other.example.com"},
	}
	f := newFakeZitadel(t, zitadelUserinfo("o1", roles))
	res, u, err := signInZitadel(t, f, oidc.ZitadelConfig{ProjectID: "p9"})
	if err != nil {
		t.Fatal(err)
	}
	sc := strings.Fields(u.Query().Get("scope"))
	for _, want := range []string{"openid", "urn:zitadel:iam:org:project:id:p9:aud", "urn:zitadel:iam:org:projects:roles"} {
		found := false
		for _, s := range sc {
			found = found || s == want
		}
		if !found {
			t.Fatalf("scope %q missing from %v", want, sc)
		}
	}
	id := res.Identity
	if got := strings.Join(id.RoleNames(), ","); got != "admin,member" {
		t.Fatalf("RoleNames = %s", got)
	}
	if id.Roles["member"]["o2"] != "other.example.com" {
		t.Fatalf("Roles = %v", id.Roles)
	}
	if got := strings.Join(id.RolesIn("o2"), ","); got != "member" {
		t.Fatalf("RolesIn(o2) = %s", got)
	}
}

func TestZitadelProjectSpecificRoleClaimWins(t *testing.T) {
	ui := zitadelUserinfo("o1", map[string]map[string]string{"other": {"o1": "d"}})
	ui["urn:zitadel:iam:org:project:p9:roles"] = map[string]any{"mine": map[string]any{"o1": "d"}}
	f := newFakeZitadel(t, ui)
	res, _, err := signInZitadel(t, f, oidc.ZitadelConfig{ProjectID: "p9"})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Identity.RoleNames(); len(got) != 1 || got[0] != "mine" {
		t.Fatalf("roles = %v", got)
	}
}

func TestZitadelRequireRole(t *testing.T) {
	f := newFakeZitadel(t, zitadelUserinfo("o1", nil))
	_, _, err := signInZitadel(t, f, oidc.ZitadelConfig{ProjectID: "p9", RequireRole: true})
	if !errors.Is(err, oidc.ErrNoRole) {
		t.Fatalf("err = %v, want ErrNoRole", err)
	}
	// Without the requirement the same login passes.
	if _, _, err := signInZitadel(t, f, oidc.ZitadelConfig{ProjectID: "p9"}); err != nil {
		t.Fatal(err)
	}
}

func TestZitadelRequireRoleNeedsProject(t *testing.T) {
	f := newFakeZitadel(t, nil)
	_, err := oidc.Zitadel(context.Background(), f.srv.URL, "c", "s",
		oidc.ZitadelConfig{RequireRole: true, HTTPClient: f.srv.Client()})
	if !errors.Is(err, oidc.ErrProviderMisconfigured) {
		t.Fatalf("err = %v", err)
	}
}

func TestZitadelOrgRestriction(t *testing.T) {
	f := newFakeZitadel(t, zitadelUserinfo("o1", nil))
	_, u, err := signInZitadel(t, f, oidc.ZitadelConfig{OrgID: "o1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(u.Query().Get("scope"), "urn:zitadel:iam:org:id:o1") {
		t.Fatalf("scope = %q", u.Query().Get("scope"))
	}
	_, _, err = signInZitadel(t, f, oidc.ZitadelConfig{OrgID: "o2"})
	if !errors.Is(err, oidc.ErrWrongOrganization) {
		t.Fatalf("err = %v, want ErrWrongOrganization", err)
	}
}

func TestZitadelDiscoveryChecks(t *testing.T) {
	f := newFakeZitadel(t, nil)
	f.issuer = "https://evil.example.com"
	_, err := oidc.Zitadel(context.Background(), f.srv.URL, "c", "s", oidc.ZitadelConfig{HTTPClient: f.srv.Client()})
	if !errors.Is(err, oidc.ErrProviderMisconfigured) {
		t.Fatalf("issuer mismatch: %v", err)
	}
	_, err = oidc.Zitadel(context.Background(), "http://idp.example.com", "c", "s", oidc.ZitadelConfig{})
	if !errors.Is(err, oidc.ErrProviderMisconfigured) {
		t.Fatalf("plain http issuer: %v", err)
	}
}

func TestZitadelLoopbackHTTP(t *testing.T) {
	f := newFakeZitadel(t, nil)
	plain := httptest.NewServer(f.srv.Config.Handler)
	defer plain.Close()
	f.issuer = plain.URL // discovery answers with whichever URL it is asked on
	_, err := oidc.Zitadel(context.Background(), plain.URL, "c", "s", oidc.ZitadelConfig{})
	if err == nil {
		t.Fatal("http loopback accepted without AllowLoopbackHTTP")
	}
	// Endpoints in the document point at the TLS server, so only the
	// issuer check is under test here.
	if _, err := oidc.Zitadel(context.Background(), plain.URL, "c", "s",
		oidc.ZitadelConfig{AllowLoopbackHTTP: true}); err != nil && !errors.Is(err, oidc.ErrProviderMisconfigured) {
		t.Fatalf("unexpected: %v", err)
	}
}

// ---- back-channel logout ----

func logoutClaims(f *fakeZitadel) jwtlib.MapClaims {
	return jwtlib.MapClaims{
		"iss": f.srv.URL, "aud": []string{"cid"}, "iat": time.Now().Unix(), "jti": "j1",
		"sub": "u1", "sid": "s1",
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
}

func signLogout(t *testing.T, key *rsa.PrivateKey, kid string, c jwtlib.MapClaims) string {
	t.Helper()
	tok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, c)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newVerifier(t *testing.T, f *fakeZitadel) *oidc.LogoutVerifier {
	t.Helper()
	v, err := oidc.NewLogoutVerifier(context.Background(),
		oidc.LogoutConfig{Issuer: f.srv.URL, ClientID: "cid", HTTPClient: f.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestLogoutTokenValid(t *testing.T) {
	f := newFakeZitadel(t, nil)
	v := newVerifier(t, f)
	ev, err := v.Verify(context.Background(), signLogout(t, f.keys["k1"], "k1", logoutClaims(f)))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Subject != "u1" || ev.SessionID != "s1" || ev.JTI != "j1" || ev.Issuer != f.srv.URL {
		t.Fatalf("event = %+v", ev)
	}
}

func TestLogoutTokenSidOnlyAndSubOnly(t *testing.T) {
	f := newFakeZitadel(t, nil)
	v := newVerifier(t, f)
	c := logoutClaims(f)
	delete(c, "sub")
	if ev, err := v.Verify(context.Background(), signLogout(t, f.keys["k1"], "k1", c)); err != nil || ev.SessionID != "s1" {
		t.Fatalf("sid only: %+v %v", ev, err)
	}
	c = logoutClaims(f)
	delete(c, "sid")
	if ev, err := v.Verify(context.Background(), signLogout(t, f.keys["k1"], "k1", c)); err != nil || ev.Subject != "u1" {
		t.Fatalf("sub only: %+v %v", ev, err)
	}
}

func TestLogoutTokenRejections(t *testing.T) {
	f := newFakeZitadel(t, nil)
	v := newVerifier(t, f)
	k := f.keys["k1"]
	cases := map[string]func(c jwtlib.MapClaims){
		"wrong iss":        func(c jwtlib.MapClaims) { c["iss"] = "https://evil.example.com" },
		"wrong aud":        func(c jwtlib.MapClaims) { c["aud"] = []string{"other"} },
		"no iat":           func(c jwtlib.MapClaims) { delete(c, "iat") },
		"old iat":          func(c jwtlib.MapClaims) { c["iat"] = time.Now().Add(-time.Hour).Unix() },
		"future iat":       func(c jwtlib.MapClaims) { c["iat"] = time.Now().Add(time.Hour).Unix() },
		"expired":          func(c jwtlib.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"no jti":           func(c jwtlib.MapClaims) { delete(c, "jti") },
		"no events":        func(c jwtlib.MapClaims) { delete(c, "events") },
		"wrong event":      func(c jwtlib.MapClaims) { c["events"] = map[string]any{"x": map[string]any{}} },
		"no sub no sid":    func(c jwtlib.MapClaims) { delete(c, "sub"); delete(c, "sid") },
		"nonce (ID token)": func(c jwtlib.MapClaims) { c["nonce"] = "n" },
	}
	for name, mutate := range cases {
		c := logoutClaims(f)
		mutate(c)
		_, err := v.Verify(context.Background(), signLogout(t, k, "k1", c))
		if !errors.Is(err, oidc.ErrLogoutToken) {
			t.Errorf("%s: err = %v, want ErrLogoutToken", name, err)
		}
	}
	// Signed by a key the provider does not publish.
	_, err := v.Verify(context.Background(), signLogout(t, newKey(t), "k1", logoutClaims(f)))
	if !errors.Is(err, oidc.ErrLogoutToken) {
		t.Errorf("foreign key: %v", err)
	}
	// alg none.
	none := jwtlib.NewWithClaims(jwtlib.SigningMethodNone, logoutClaims(f))
	s, _ := none.SignedString(jwtlib.UnsafeAllowNoneSignatureType)
	if _, err := v.Verify(context.Background(), s); !errors.Is(err, oidc.ErrLogoutToken) {
		t.Errorf("alg none: %v", err)
	}
	// HS256 with the public modulus as secret must not be accepted.
	hs := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, logoutClaims(f))
	hs.Header["kid"] = "k1"
	s, _ = hs.SignedString([]byte(k.N.String()))
	if _, err := v.Verify(context.Background(), s); !errors.Is(err, oidc.ErrLogoutToken) {
		t.Errorf("HS256: %v", err)
	}
	if _, err := v.Verify(context.Background(), "garbage"); !errors.Is(err, oidc.ErrLogoutToken) {
		t.Errorf("garbage: %v", err)
	}
}

func TestLogoutKeyRotationRefetchesAtMostOnceInAWhile(t *testing.T) {
	f := newFakeZitadel(t, nil)
	v := newVerifier(t, f)
	now := time.Now()
	v.SetClock(func() time.Time { return now })
	f.keys["k2"] = newKey(t)
	tok := signLogout(t, f.keys["k2"], "k2", logoutClaims(f))

	hits := f.jwksHits.Load()
	// Just after the startup fetch: a new kid is not worth a refetch yet.
	if _, err := v.Verify(context.Background(), tok); !errors.Is(err, oidc.ErrLogoutToken) {
		t.Fatalf("expected refusal inside the refetch window, got %v", err)
	}
	if f.jwksHits.Load() != hits {
		t.Fatal("refetched inside the window")
	}
	now = now.Add(time.Minute)
	c := logoutClaims(f)
	c["iat"] = now.Unix()
	if _, err := v.Verify(context.Background(), signLogout(t, f.keys["k2"], "k2", c)); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
}

func TestLogoutHandler(t *testing.T) {
	f := newFakeZitadel(t, nil)
	v := newVerifier(t, f)
	var got oidc.LogoutEvent
	h := v.Handler(func(_ context.Context, ev oidc.LogoutEvent) error { got = ev; return nil })

	post := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := post(signLogout(t, f.keys["k1"], "k1", logoutClaims(f)))
	if w.Code != 200 || got.SessionID != "s1" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("valid: %d %+v %v", w.Code, got, w.Header())
	}
	if w := post("nope"); w.Code != 400 {
		t.Fatalf("invalid: %d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/logout", nil))
	if w.Code != 405 {
		t.Fatalf("GET: %d", w.Code)
	}
	failing := v.Handler(func(context.Context, oidc.LogoutEvent) error { return errors.New("db down") })
	r := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(url.Values{"logout_token": {signLogout(t, f.keys["k1"], "k1", logoutClaims(f))}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	failing.ServeHTTP(w, r)
	if w.Code != 500 {
		t.Fatalf("end failure: %d", w.Code)
	}
}

// TestZitadelIDTokenAndLogoutURL: the id_token comes back untouched in
// Result.IDToken and LogoutURL puts it into the end_session request as
// id_token_hint, so Zitadel ends that session without asking the user.
func TestZitadelIDTokenAndLogoutURL(t *testing.T) {
	f := newFakeZitadel(t, zitadelUserinfo("o1", nil))
	res, _, err := signInZitadel(t, f, oidc.ZitadelConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if res.IDToken != "raw.id.token" {
		t.Fatalf("IDToken = %q", res.IDToken)
	}
	p, err := oidc.Zitadel(context.Background(), f.srv.URL, "cid", "", oidc.ZitadelConfig{HTTPClient: f.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if p.EndSessionURL != f.srv.URL+"/oidc/v1/end_session" {
		t.Fatalf("EndSessionURL = %q", p.EndSessionURL)
	}
	u, err := url.Parse(p.LogoutURL(res.IDToken, "https://app.example.com/"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path != "/oidc/v1/end_session" || q.Get("client_id") != "cid" || q.Get("id_token_hint") != "raw.id.token" ||
		q.Get("post_logout_redirect_uri") != "https://app.example.com/" {
		t.Fatalf("LogoutURL = %s", u)
	}
	// Without a hint the parameter is left out rather than sent empty.
	if strings.Contains(p.LogoutURL("", ""), "id_token_hint") {
		t.Fatal("empty hint must not be sent")
	}
}
