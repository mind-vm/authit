package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/mind-vm/authit/store"
)

// ErrNoRole means the sign-in carried no project role and
// ZitadelConfig.RequireRole is set. The user is authenticated at Zitadel but
// has not been granted anything in this project, so no account is created or
// touched. Show "ask your administrator for access", not a generic failure.
var ErrNoRole = errors.New("authit/oidc: the identity provider granted this user no role")

// ErrWrongOrganization means ZitadelConfig.OrgID is set and the user belongs
// to a different Zitadel organization.
var ErrWrongOrganization = errors.New("authit/oidc: the user belongs to a different organization")

// Zitadel claim and scope names.
const (
	zitadelScopeResourceOwner = "urn:zitadel:iam:user:resourceowner"
	zitadelScopeRoles         = "urn:zitadel:iam:org:projects:roles"
	zitadelClaimOrgID         = "urn:zitadel:iam:user:resourceowner:id"
	zitadelClaimOrgName       = "urn:zitadel:iam:user:resourceowner:name"
	zitadelClaimRoles         = "urn:zitadel:iam:org:project:roles"
)

// ZitadelConfig tunes Zitadel. Every field is optional.
type ZitadelConfig struct {
	// ProjectID, when set, requests the project audience
	// (urn:zitadel:iam:org:project:id:<id>:aud) and the project roles
	// (urn:zitadel:iam:org:projects:roles), and fills Identity.Roles.
	ProjectID string
	// OrgID, when set, limits sign-in to that Zitadel organization: the
	// scope urn:zitadel:iam:org:id:<id> is requested and a user whose
	// resource owner is another organization gets ErrWrongOrganization.
	OrgID string
	// RequireRole refuses a sign-in without any project role with
	// ErrNoRole. It needs ProjectID. The refusal happens while the identity
	// is read, so Service.Complete returns it before any user is created.
	RequireRole bool
	// Scopes are added to the scopes authit requests itself.
	Scopes []string
	// AllowLoopbackHTTP permits an http:// issuer on localhost, like
	// Provider.AllowLoopbackHTTP; it is copied to the Provider.
	AllowLoopbackHTTP bool
	// HTTPClient fetches the discovery document. Defaults to a client with
	// DefaultHTTPTimeout.
	HTTPClient *http.Client
}

// discovery is the part of the OIDC discovery document authit uses.
type discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

// discover fetches issuer/.well-known/openid-configuration and checks that
// the document names the issuer it was fetched from.
func discover(ctx context.Context, client *http.Client, issuer string, loopback bool) (discovery, error) {
	issuer = strings.TrimRight(issuer, "/")
	if err := checkURL(issuer, loopback); err != nil {
		return discovery{}, fmt.Errorf("%w: issuer %w", ErrProviderMisconfigured, err)
	}
	if client == nil {
		client = &http.Client{Timeout: DefaultHTTPTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return discovery{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return discovery{}, fmt.Errorf("%w: %w", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return discovery{}, fmt.Errorf("%w: discovery returned %s", ErrProviderUnreachable, resp.Status)
	}
	var d discovery
	if err := json.NewDecoder(limitBody(resp)).Decode(&d); err != nil {
		return discovery{}, fmt.Errorf("%w: decoding discovery: %w", ErrProviderUnreachable, err)
	}
	// A document that names another issuer is a redirect attack or a
	// misconfigured proxy; either way its endpoints are not to be trusted.
	if strings.TrimRight(d.Issuer, "/") != issuer {
		return discovery{}, fmt.Errorf("%w: discovery names issuer %q, expected %q", ErrProviderMisconfigured, d.Issuer, issuer)
	}
	return d, nil
}

func checkURL(u string, loopback bool) error {
	if strings.HasPrefix(u, "https://") {
		return nil
	}
	if loopback && strings.HasPrefix(u, "http://") {
		if parsed, err := url.Parse(u); err == nil && isLoopbackHost(parsed.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("%q must be https", u)
}

// Zitadel returns a Provider for a Zitadel instance. The endpoints come from
// OIDC discovery on the issuer, fetched once, now, so a wrong issuer fails at
// startup. The Provider's ID is "zitadel".
//
// Roles are read from the userinfo response, like everything else here; no ID
// token is parsed. Identity.Roles carries them as Zitadel sends them (role,
// organization id, organization domain) and leaves what a role means to the
// application, the same way authz does.
func Zitadel(ctx context.Context, issuer, clientID, clientSecret string, cfg ZitadelConfig) (Provider, error) {
	if cfg.RequireRole && cfg.ProjectID == "" {
		return Provider{}, fmt.Errorf("%w: RequireRole needs ProjectID", ErrProviderMisconfigured)
	}
	d, err := discover(ctx, cfg.HTTPClient, issuer, cfg.AllowLoopbackHTTP)
	if err != nil {
		return Provider{}, err
	}
	scopes := []string{"openid", "email", "profile", zitadelScopeResourceOwner}
	if cfg.ProjectID != "" {
		scopes = append(scopes, "urn:zitadel:iam:org:project:id:"+cfg.ProjectID+":aud", zitadelScopeRoles)
	}
	if cfg.OrgID != "" {
		scopes = append(scopes, "urn:zitadel:iam:org:id:"+cfg.OrgID)
	}
	scopes = append(scopes, cfg.Scopes...)
	return Provider{
		ID: "zitadel", ClientID: clientID, ClientSecret: clientSecret,
		AuthURL: d.AuthorizationEndpoint, TokenURL: d.TokenEndpoint, UserInfoURL: d.UserinfoEndpoint,
		EndSessionURL:     d.EndSessionEndpoint,
		Scopes:            scopes,
		AllowLoopbackHTTP: cfg.AllowLoopbackHTTP,
		Map:               zitadelMap(cfg),
	}, nil
}

func zitadelMap(cfg ZitadelConfig) func(map[string]any) (Identity, error) {
	return func(raw map[string]any) (Identity, error) {
		id, err := standardClaims(raw)
		if err != nil {
			return Identity{}, err
		}
		id.OrgID, _ = raw[zitadelClaimOrgID].(string)
		id.OrgName, _ = raw[zitadelClaimOrgName].(string)
		if cfg.OrgID != "" && id.OrgID != cfg.OrgID {
			return Identity{}, ErrWrongOrganization
		}
		id.Roles = zitadelRoles(raw, cfg.ProjectID)
		if cfg.RequireRole && len(id.Roles) == 0 {
			return Identity{}, ErrNoRole
		}
		id.Email = store.NormalizeEmail(id.Email)
		return id, nil
	}
}

// zitadelRoles reads the role claim: role -> organization id -> domain. With
// a project id the project-specific claim wins when present.
func zitadelRoles(raw map[string]any, projectID string) map[string]map[string]string {
	keys := []string{zitadelClaimRoles}
	if projectID != "" {
		keys = []string{"urn:zitadel:iam:org:project:" + projectID + ":roles", zitadelClaimRoles}
	}
	for _, k := range keys {
		m, ok := raw[k].(map[string]any)
		if !ok {
			continue
		}
		roles := make(map[string]map[string]string, len(m))
		for role, orgs := range m {
			om, _ := orgs.(map[string]any)
			roles[role] = make(map[string]string, len(om))
			for org, domain := range om {
				roles[role][org], _ = domain.(string)
			}
		}
		if len(roles) > 0 {
			return roles
		}
	}
	return nil
}

// RoleNames returns the names of Roles, sorted.
func (i Identity) RoleNames() []string {
	names := make([]string, 0, len(i.Roles))
	for r := range i.Roles {
		names = append(names, r)
	}
	sort.Strings(names)
	return names
}

// RolesIn returns the sorted role names granted in the organization orgID.
func (i Identity) RolesIn(orgID string) []string {
	var names []string
	for r, orgs := range i.Roles {
		if _, ok := orgs[orgID]; ok {
			names = append(names, r)
		}
	}
	sort.Strings(names)
	return names
}
