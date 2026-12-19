//go:build integration

package oidcprovider

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// A separately registered customer backend signs in the same Member. It
// never uses the portal cookie, the BFF or a credential copied from either.
func customerAdministration(t *testing.T, f *fixture) (string, func(method, path, body string, want int) map[string]any) {
	t.Helper()
	secret := rand.Text()
	cfg := f.service.configuration
	app, err := f.store.CreateOIDCClient(t.Context(), identity.OperatorPrincipal(), identity.OIDCClientRegistration{
		Client:              config.Client{SecretSHA256: config.SecretHash(secret), RedirectURIs: []string{callback}, SubjectKind: "member", ManagementAccess: true, Preauthorized: true, SessionRefresh: true},
		OwnerOrganizationID: f.store.SystemOrganizationID(), System: true,
	}, cfg.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	// Use the very same restricted HTTPS endpoint as the BFF. Below the
	// provisioning boundary only the published protocol and wire names apply.
	api := f.managementAPI
	auth, verifier := f.authorization(app.ClientID, "openid memberid.management", url.Values{"resource": {f.server.URL + "/management"}, "login_hint": {f.member.ID}, "prompt": {"none"}})
	f.status(auth, 302)
	page := f.call(f.browser, "GET", auth.header.Get("Location"), nil, nil)
	f.status(page, 303)
	redirect := f.call(f.browser, "GET", page.header.Get("Location"), nil, nil)
	f.status(redirect, 302)
	loc, err := url.Parse(redirect.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	grant := f.call(f.server.Client(), "POST", "/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {callback}, "code_verifier": {verifier},
	}, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(app.ClientID+":"+secret))})
	f.status(grant, 200)
	token := jsonObject(t, grant)["access_token"].(string)
	return app.ClientID, func(method, path, body string, want int) map[string]any {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, api.URL+"/api/v1/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		requestID := uuid.NewString()
		req.Header.Set("X-Request-ID", requestID)
		req.Header.Set("Content-Type", "application/json")
		response, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.Header.Get("X-Request-ID") != requestID {
			t.Fatal("management request correlation lost")
		}
		var data map[string]any
		if response.StatusCode != want || json.NewDecoder(response.Body).Decode(&data) != nil {
			t.Fatalf("customer %s returned %d, want %d", path, response.StatusCode, want)
		}
		return data
	}
}

func TestPortalRegistrations(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		customer, direct := customerAdministration(t, f)
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		regs := "organizations/" + f.member.OrganizationID + "/oidc-applications"
		foreign := "organizations/" + f.otherMember.OrganizationID + "/oidc-applications"
		for _, path := range []string{"oidc-applications", "oidc-private-logout-destinations", foreign} {
			call("GET", path, "", 403)
			direct("GET", path, "", 403)
		}
		const register = `{"displayName":"Workspace","redirectUris":["https://rp.example.test/cb"]}`
		portalAction(t, f, portal, "POST", regs, "stale", register, 403)
		for _, body := range []string{`{"displayName":"x","managementAccess":true}`, `{"DisplayName":"x"}`, `{"displayName":"x","displayName":"x"}`, `{"displayName":null}`, register + "{}"} {
			call("POST", regs, body, 400)
		}
		call("GET", regs+"?organizationId="+f.otherMember.OrganizationID, "", 400)
		created := call("POST", regs, register, 200)
		id := created["application"].(map[string]any)["clientId"].(string)
		path := regs + "/" + id
		const rotate = `{"expectedRevision":1}`
		rotated := call("POST", path+"/rotate-secret", rotate, 200)
		if rotated["clientSecret"] == nil || rotated["clientSecret"] == "" || rotated["clientSecret"] == created["clientSecret"] {
			t.Fatal("missing replacement credential")
		}
		call("POST", path+"/rotate-secret", rotate, 409)
		direct("POST", path+"/rotate-secret", rotate, 409)
		const rename = `{"expectedRevision":2,"displayName":"Renamed","redirectUris":["https://rp.example.test/cb"]}`
		direct("PATCH", path, rename, 200)
		call("PATCH", path, rename, 409)
		list := call("GET", regs, "", 200)
		for _, org := range list["organizations"].([]any) {
			if len(org.(map[string]any)) != 2 {
				t.Fatal("excess organization details")
			}
		}
		for _, result := range []map[string]any{list, direct("GET", regs, "", 200)} {
			found := false
			for _, entry := range result["items"].([]any) {
				item := entry.(map[string]any)
				if _, ok := item["clientSecret"]; ok {
					t.Fatal("repeated client secret")
				}
				if item["clientId"] == id && item["displayName"] == "Renamed" && item["revision"] == float64(3) {
					found = true
				}
			}
			if !found {
				t.Fatal("customer edit missing")
			}
		}
		call("GET", path+"/audience", "", 200)
		call("PUT", path+"/audience", `{"expectedRevision":3,"audience":"enrollable"}`, 200)
		call("PUT", path+"/status", `{"expectedRevision":4,"enabled":false}`, 200)
		var actors, clients, requests int
		var includesCustomer bool
		err := f.store.Database().QueryRow(t.Context(), `SELECT count(DISTINCT actor),count(DISTINCT snapshot->>'callingClientId'),
  count(DISTINCT snapshot->>'requestId'),bool_or(snapshot->>'callingClientId'=$2)
  FROM management_events WHERE actor=$1 AND changes->>'clientId'=$3`, f.member.ID, customer, id).Scan(&actors, &clients, &requests, &includesCustomer)
		if err != nil || actors != 1 || clients != 2 || requests < 3 || !includesCustomer {
			t.Fatal("unexpected application audit", err, actors, clients, requests)
		}
		ageManagementLogin(t, f)
		challenge := call("POST", path+"/rotate-secret", `{"expectedRevision":5}`, 401)
		if challenge["verification"] == nil {
			t.Fatal("missing verification")
		}
	})
}
