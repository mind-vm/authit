package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

// ErrLogoutToken means a logout token failed validation under OpenID Connect
// Back-Channel Logout 1.0 section 2.6. The wrapped message says which check.
var ErrLogoutToken = errors.New("authit/oidc: invalid logout token")

const backChannelEvent = "http://schemas.openid.net/event/backchannel-logout"

// LogoutEvent is what a valid logout token asks for.
type LogoutEvent struct {
	// Issuer is the provider that sent it.
	Issuer string
	// Subject is the user to sign out. May be empty if SessionID is set.
	Subject string
	// SessionID is the provider's session to end. May be empty if Subject
	// is set, which means every session of that user.
	SessionID string
	// JTI is the token's unique id. Verifier does not remember it; a host
	// that wants replay protection beyond the short IssuedAt window keeps
	// the ids it has seen.
	JTI string
	// IssuedAt is the token's iat.
	IssuedAt time.Time
}

// LogoutConfig configures a LogoutVerifier.
type LogoutConfig struct {
	// Issuer and ClientID are what the token's iss and aud must equal.
	Issuer   string
	ClientID string
	// MaxAge bounds how old a token's iat may be. Default 5 minutes.
	MaxAge time.Duration
	// AllowLoopbackHTTP permits an http:// issuer on localhost.
	AllowLoopbackHTTP bool
	// HTTPClient fetches discovery and the JWKS. Defaults to a client with
	// DefaultHTTPTimeout.
	HTTPClient *http.Client
}

// LogoutVerifier validates logout tokens from one provider for one client.
// It is safe for concurrent use.
type LogoutVerifier struct {
	cfg     LogoutConfig
	jwksURI string
	client  *http.Client

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
	now       func() time.Time
}

// minJWKSRefetch limits how often an unknown key id may trigger a refetch, so
// forged tokens with random kids cannot turn this endpoint into a request
// amplifier against the provider.
const minJWKSRefetch = 30 * time.Second

// NewLogoutVerifier discovers the provider's JWKS and returns a verifier.
func NewLogoutVerifier(ctx context.Context, cfg LogoutConfig) (*LogoutVerifier, error) {
	if cfg.ClientID == "" {
		return nil, fmt.Errorf("%w: LogoutConfig.ClientID is required", ErrProviderMisconfigured)
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 5 * time.Minute
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: DefaultHTTPTimeout}
	}
	d, err := discover(ctx, client, cfg.Issuer, cfg.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	if d.JWKSURI == "" {
		return nil, fmt.Errorf("%w: discovery has no jwks_uri", ErrProviderMisconfigured)
	}
	if err := checkURL(d.JWKSURI, cfg.AllowLoopbackHTTP); err != nil {
		return nil, fmt.Errorf("%w: jwks_uri %w", ErrProviderMisconfigured, err)
	}
	cfg.Issuer = d.Issuer
	v := &LogoutVerifier{cfg: cfg, jwksURI: d.JWKSURI, client: client, now: time.Now}
	if err := v.refresh(ctx); err != nil {
		return nil, err
	}
	return v, nil
}

// Verify checks a logout token and returns what it asks for. Every failure
// wraps ErrLogoutToken except an unreachable JWKS (ErrProviderUnreachable).
func (v *LogoutVerifier) Verify(ctx context.Context, raw string) (LogoutEvent, error) {
	var claims struct {
		jwtlib.RegisteredClaims
		SID    string                    `json:"sid"`
		Events map[string]map[string]any `json:"events"`
		Nonce  *json.RawMessage          `json:"nonce"`
	}
	var keyErr error
	parser := jwtlib.NewParser(
		jwtlib.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"}),
		jwtlib.WithIssuer(v.cfg.Issuer),
		jwtlib.WithAudience(v.cfg.ClientID),
		jwtlib.WithIssuedAt(),
		jwtlib.WithTimeFunc(v.now),
		jwtlib.WithLeeway(time.Minute),
	)
	_, err := parser.ParseWithClaims(raw, &claims, func(t *jwtlib.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		k, err := v.key(ctx, kid)
		keyErr = err
		return k, err
	})
	if err != nil {
		if errors.Is(keyErr, ErrProviderUnreachable) {
			return LogoutEvent{}, keyErr
		}
		return LogoutEvent{}, fmt.Errorf("%w: %w", ErrLogoutToken, err)
	}
	if claims.IssuedAt == nil {
		return LogoutEvent{}, fmt.Errorf("%w: no iat", ErrLogoutToken)
	}
	iat := claims.IssuedAt.Time
	if v.now().Sub(iat) > v.cfg.MaxAge {
		return LogoutEvent{}, fmt.Errorf("%w: iat is older than %s", ErrLogoutToken, v.cfg.MaxAge)
	}
	if claims.ID == "" {
		return LogoutEvent{}, fmt.Errorf("%w: no jti", ErrLogoutToken)
	}
	if _, ok := claims.Events[backChannelEvent]; !ok {
		return LogoutEvent{}, fmt.Errorf("%w: events has no back-channel logout member", ErrLogoutToken)
	}
	if claims.Nonce != nil {
		// A nonce marks an ID token. Accepting one here would let an ID
		// token be replayed as a logout request.
		return LogoutEvent{}, fmt.Errorf("%w: a logout token must not carry a nonce", ErrLogoutToken)
	}
	if claims.Subject == "" && claims.SID == "" {
		return LogoutEvent{}, fmt.Errorf("%w: neither sub nor sid", ErrLogoutToken)
	}
	return LogoutEvent{
		Issuer: claims.Issuer, Subject: claims.Subject, SessionID: claims.SID,
		JTI: claims.ID, IssuedAt: iat,
	}, nil
}

// Handler is the back-channel logout endpoint. It takes the POSTed
// logout_token, verifies it and calls end with the result; end must end the
// matching sessions in the application. It answers 200 on success, 400 for an
// invalid token, 502 if the JWKS cannot be fetched and 500 if end fails, with
// Cache-Control: no-store as the specification requires.
func (v *LogoutVerifier) Handler(end func(ctx context.Context, ev LogoutEvent) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ev, err := v.Verify(r.Context(), r.PostFormValue("logout_token"))
		switch {
		case errors.Is(err, ErrProviderUnreachable):
			http.Error(w, "identity provider unreachable", http.StatusBadGateway)
			return
		case err != nil:
			http.Error(w, "invalid logout token", http.StatusBadRequest)
			return
		}
		if err := end(r.Context(), ev); err != nil {
			http.Error(w, "logout failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

// key returns the key with the given kid, refetching the JWKS once if it is
// unknown and the last fetch is old enough.
func (v *LogoutVerifier) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.lookup(kid); ok {
		return k, nil
	}
	if v.now().Sub(v.fetchedAt) >= minJWKSRefetch {
		if err := v.fetchLocked(ctx); err != nil {
			return nil, err
		}
		if k, ok := v.lookup(kid); ok {
			return k, nil
		}
	}
	return nil, fmt.Errorf("no key with kid %q", kid)
}

func (v *LogoutVerifier) lookup(kid string) (crypto.PublicKey, bool) {
	if k, ok := v.keys[kid]; ok {
		return k, true
	}
	// A token without kid is only unambiguous with a single key.
	if kid == "" && len(v.keys) == 1 {
		for _, k := range v.keys {
			return k, true
		}
	}
	return nil, false
}

func (v *LogoutVerifier) refresh(ctx context.Context) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.fetchLocked(ctx)
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *LogoutVerifier) fetchLocked(ctx context.Context) error {
	v.fetchedAt = v.now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURI, nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: fetching JWKS: %w", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: JWKS returned %s", ErrProviderUnreachable, resp.Status)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(limitBody(resp)).Decode(&set); err != nil {
		return fmt.Errorf("%w: decoding JWKS: %w", ErrProviderUnreachable, err)
	}
	keys := make(map[string]crypto.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if pub, err := k.public(); err == nil {
			keys[k.Kid] = pub
		}
	}
	v.keys = keys
	return nil
}

func b64int(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

func (k jwk) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64int(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64int(k.E)
		if err != nil || !e.IsInt64() || e.Int64() < 3 {
			return nil, errors.New("bad exponent")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "EC":
		var c elliptic.Curve
		switch k.Crv {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		case "P-521":
			c = elliptic.P521()
		default:
			return nil, errors.New("unsupported curve")
		}
		x, err := b64int(k.X)
		if err != nil {
			return nil, err
		}
		y, err := b64int(k.Y)
		if err != nil {
			return nil, err
		}
		pub := &ecdsa.PublicKey{Curve: c, X: x, Y: y}
		if !c.IsOnCurve(x, y) {
			return nil, errors.New("point not on curve")
		}
		return pub, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, errors.New("unsupported curve")
		}
		b, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("bad Ed25519 key")
		}
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("unsupported key type")
}
