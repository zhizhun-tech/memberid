//go:build integration

package oidcprovider

import (
	"context"
	"net/url"
	"slices"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (f *fixture) authenticatedRenewalContext() context.Context {
	f.t.Helper()
	ctx := context.WithValue(f.t.Context(), authenticatedClientKey{}, &authenticatedClient{})
	if err := f.service.storage.AuthorizeClientIDSecret(ctx, exampleClientID, f.secret); err != nil {
		f.t.Fatal(err)
	}
	return ctx
}

func TestPublicClientCannotRenew(t *testing.T) {
	f := newFixture(t)
	c := identity.OIDCClient{SubjectKind: "member", ManagementAccess: true, ManagementCLI: true, RedirectURIs: []string{identity.ManagementCLIRedirect}}
	reg, err := f.store.CreateOIDCClient(t.Context(), identity.OperatorPrincipal(), identity.OIDCClientRegistration{OwnerOrganizationID: f.store.SystemOrganizationID(), System: true, Client: c}, identity.OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	c.ID = reg.ClientID
	if err := identity.ValidateOIDCClients([]identity.OIDCClient{c}, identity.OIDCURLPolicy{}); err != nil {
		t.Fatal(err)
	}
	for _, offline := range []bool{false, true} {
		c.Refresh, c.SessionRefresh = offline, !offline
		if identity.ValidateOIDCClients([]identity.OIDCClient{c}, identity.OIDCURLPolicy{}) == nil {
			t.Fatal("public renewal accepted")
		}
	}
	// Even a stale approval and verifier cannot make a CLI confidential.
	f.updateClient(reg.ClientID, func(c *config.Client) {
		c.Refresh = true
		c.SessionRefresh = true
		c.Preauthorized = true
		c.SecretSHA256 = config.SecretHash(f.secret)
	})
	discover := func(want bool) {
		t.Helper()
		r := f.call(browserClient(), "GET", "/.well-known/openid-configuration", nil, nil)
		f.status(r, 200)
		d := jsonObject(t, r)
		if slices.Contains(d["grant_types_supported"].([]any), any("refresh_token")) != want || slices.Contains(d["scopes_supported"].([]any), any("offline_access")) != want {
			t.Fatal("incorrect renewal discovery")
		}
	}
	discover(false)
	f.updateClient(exampleClientID, func(c *config.Client) { c.Refresh = true })
	discover(true)
	r, _ := f.authorization(reg.ClientID, "openid offline_access", url.Values{"redirect_uri": {"http://127.0.0.1:48231/memberid/callback"}})
	u, err := url.Parse(r.header.Get("Location"))
	if err != nil || u.Query().Get("code") != "" || u.Query().Get("error") != "invalid_scope" {
		t.Fatalf("public offline request: %d %v", r.status, u)
	}
	rt := f.refreshTokens()["refresh_token"].(string)
	if r := f.refresh(reg.ClientID, rt, ""); r.status != 400 && r.status != 401 {
		t.Fatal("public refresh accepted", r.status)
	}
	f.status(f.refresh(exampleClientID, rt, ""), 200)
}

func TestRefreshEligibilityRequiresAuthenticatedClient(t *testing.T) {
	f := newConfiguredFixture(t, true)
	rt := f.refreshTokens()["refresh_token"].(string)
	ctx := t.Context()
	req, err := f.service.storage.TokenRequestByRefreshToken(ctx, rt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.service.storage.CreateAccessAndRefreshTokens(ctx, req, rt); err == nil {
		t.Fatal("renewed without client authentication")
	}
	for _, auth := range []map[string]string{nil, {"Authorization": basicCredential(exampleClientID, "wrong")}} {
		r := f.call(browserClient(), "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {exampleClientID}}, auth)
		if r.status != 400 && r.status != 401 {
			t.Fatal("accepted missing or invalid client authentication", r.status)
		}
	}
	f.invalidRefresh(secondClientID, rt)
	f.status(f.refresh(exampleClientID, rt, ""), 200)
}
