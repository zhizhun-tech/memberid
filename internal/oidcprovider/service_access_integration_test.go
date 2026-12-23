//go:build integration

package oidcprovider

import (
	"fmt"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (a *applicationAPI) serviceApplication() (string, string) {
	a.t.Helper()
	registered := a.request(a.owner, "POST", appRoot+a.owner.OrganizationID+"/oidc-applications", `{"displayName":"Catalog","clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, 200)
	return registered["application"].(map[string]any)["clientId"].(string), registered["clientSecret"].(string)
}

func (a *applicationAPI) accountFor(m identity.Member, name, key string) string {
	a.t.Helper()
	body := fmt.Sprintf(`{"displayName":%q,"creationKey":%q}`, name, key)
	return a.request(m, "POST", appRoot+m.OrganizationID+"/service-accounts", body, 200)["id"].(string)
}

func serviceAccessPath(org, client, account string) string {
	if account == "" {
		return appRoot + org + "/application-identities/" + client + "/service-access"
	}
	return appRoot + org + "/service-accounts/" + account + "/hosts/" + client
}

func (a *applicationAPI) trust(m identity.Member, client, account string, enabled bool) map[string]any {
	a.t.Helper()
	path := serviceAccessPath(m.OrganizationID, client, account)
	r := a.request(m, "GET", path, "", 200)
	if r["controllerId"] != a.owner.OrganizationID || r["clientId"] != client || r["available"] != true {
		a.t.Fatal("incorrect controller review", r)
	}
	body := fmt.Sprintf(`{"enabled":%t,"expectedReview":%q}`, enabled, r["review"])
	out := a.request(m, "PUT", path, body, 200)
	a.request(m, "PUT", path, body, 409)
	if out["enabled"] != enabled || out["review"] == r["review"] || out["revision"] != r["revision"].(float64)+1 {
		a.t.Fatal("missing decision revision", out)
	}
	return out
}

func TestServiceCredentialsDuringPause(t *testing.T) {
	a := newApplicationAPI(t)
	app, _ := a.serviceApplication()
	registration := appRoot + a.owner.OrganizationID + "/oidc-applications/" + app
	access := serviceAccessPath(a.consumer.OrganizationID, app, "")
	a.trust(a.consumer, app, "", true)
	a.request(a.owner, "PATCH", registration, `{"expectedRevision":1,"enabled":false}`, 200)
	a.request(a.owner, "POST", registration+"/rotate-secret", `{"expectedRevision":2}`, 200)
	if a.request(a.consumer, "GET", access, "", 200)["enabled"] != true {
		t.Fatal("secret rotation withdrew service access")
	}
	const fields = `"displayName":"Catalog","redirectUris":["https://worker.example.test/callback"]`
	a.request(a.owner, "PATCH", registration, `{"expectedRevision":3,"clientCredentials":false,`+fields+`}`, 200)
	a.request(a.owner, "PATCH", registration, `{"expectedRevision":4,"clientCredentials":true,`+fields+`}`, 200)
	a.request(a.owner, "PATCH", registration, `{"expectedRevision":5,"enabled":true}`, 200)
	if a.request(a.consumer, "GET", access, "", 200)["enabled"] != false {
		t.Fatal("restoring Client Credentials revived withdrawn service access")
	}
}

func TestServiceHostingTrust(t *testing.T) {
	a := newApplicationAPI(t)
	ctx := t.Context()
	org, other := a.consumer.OrganizationID, a.third.OrganizationID
	first, key := a.serviceApplication()
	second, _ := a.serviceApplication()
	x := a.accountFor(a.consumer, "Assistant", "11111111-1111-4111-8111-111111111111")
	y := a.accountFor(a.consumer, "Indexer", "22222222-2222-4222-8222-222222222222")
	z := a.accountFor(a.third, "Assistant", "33333333-3333-4333-8333-333333333333")
	a.request(a.owner, "GET", serviceAccessPath(org, first, x), "", 403)
	a.request(a.consumer, "GET", serviceAccessPath(org, first, z), "", 404)
	a.request(a.consumer, "GET", serviceAccessPath(org, x, y), "", 404)
	host := a.trust(a.consumer, first, x, true)
	local := host["applicationIdentityId"].(string)
	if a.trust(a.consumer, first, y, true)["applicationIdentityId"] != local {
		t.Fatal("duplicate Application Identity")
	}
	fallback := a.trust(a.consumer, second, x, true)
	foreign := a.trust(a.third, first, z, true)
	if fallback["applicationIdentityId"] == local || foreign["applicationIdentityId"] == local {
		t.Fatal("identity reused")
	}
	resolve := func(path identity.ServicePath, want string) string {
		t.Helper()
		s, err := identity.ResolveServiceSubject(ctx, a.store.Database(), path)
		if want == "" {
			if err != identity.ErrNotFound && err != identity.ErrInvalid {
				t.Fatal("unexpected service result", path, s, err)
			}
			return ""
		}
		kind := "serviceAccount"
		if path.Use == "application" {
			kind = "applicationIdentity"
		}
		if err != nil || s.ID != want || s.Kind != kind || s.Version == "" {
			t.Fatal("unexpected subject", s, err)
		}
		return s.Version
	}
	direct := identity.ServicePath{OrganizationID: org, ClientID: first, Use: "application"}
	resolve(direct, "")
	a.applicationToken(basicCredential(first, key), org, 400)
	if a.trust(a.consumer, first, "", true)["applicationIdentityId"] != local {
		t.Fatal("direct subject changed")
	}
	directVersion := resolve(direct, local)
	hosted := identity.ServicePath{OrganizationID: org, ClientID: first, Use: "host", BindingID: host["bindingId"].(string)}
	otherHost := identity.ServicePath{OrganizationID: org, ClientID: second, Use: "host", BindingID: fallback["bindingId"].(string)}
	version := resolve(hosted, x)
	otherVersion := resolve(otherHost, x)
	resolve(identity.ServicePath{OrganizationID: other, ClientID: first, Use: "host", BindingID: foreign["bindingId"].(string)}, z)
	for _, p := range []identity.ServicePath{
		{OrganizationID: org, ClientID: first},
		{OrganizationID: org, ClientID: first, Use: "host"},
		{OrganizationID: org, ClientID: first, Use: "application", BindingID: hosted.BindingID},
		{OrganizationID: org, ClientID: second, Use: "host", BindingID: hosted.BindingID},
		{OrganizationID: org, ClientID: first, Use: "host", BindingID: x},
		{OrganizationID: other, ClientID: first, Use: "host", BindingID: hosted.BindingID},
	} {
		resolve(p, "")
	}
	account := appRoot + org + "/service-accounts/" + x
	id := a.request(a.consumer, "PATCH", account, `{"expectedRevision":1,"clientAction":"register"}`, 200)["clientId"].(string)
	self := identity.ServicePath{OrganizationID: org, ClientID: id, Use: "account"}
	selfVersion := resolve(self, x)
	resolve(identity.ServicePath{OrganizationID: org, ClientID: id, Use: "host", BindingID: hosted.BindingID}, "")
	// A management grant and a new credential do not create or alter any host path.
	admin := appRoot + org + "/application-identities/" + first + "/administrator"
	if a.request(a.consumer, "PUT", admin, `{"enabled":true}`, 200)["id"] != local {
		t.Fatal("administrator assignment changed subject")
	}
	app := identity.Member{ID: first}
	a.tokens[first] = a.applicationToken(basicCredential(first, key), org, 200)
	path := serviceAccessPath(org, first, x)
	a.request(app, "GET", path, "", 403)
	a.request(app, "PUT", path, fmt.Sprintf(`{"expectedReview":%q,"enabled":false}`, host["review"]), 403)
	before := a.request(a.consumer, "GET", path, "", 200)
	registration := appRoot + a.owner.OrganizationID + "/oidc-applications/" + first
	a.request(a.owner, "PUT", appRoot+a.owner.OrganizationID+"/application-identities/"+first+"/administrator", `{"enabled":true}`, 200)
	a.tokens[first] = a.applicationToken(basicCredential(first, key), a.owner.OrganizationID, 200)
	a.request(app, "POST", registration+"/rotate-secret", `{"expectedRevision":1}`, 403)
	rotated := a.request(a.owner, "POST", registration+"/rotate-secret", `{"expectedRevision":1}`, 200)
	a.applicationToken(basicCredential(first, key), org, 401)
	a.applicationToken(basicCredential(first, rotated["clientSecret"].(string)), org, 200)
	if resolve(hosted, x) != version {
		t.Fatal("rotation changed trust")
	}
	a.request(a.consumer, "PUT", path, fmt.Sprintf(`{"expectedReview":%q,"enabled":false}`, before["review"]), 409)
	a.trust(a.consumer, first, x, false)
	resolve(hosted, "")
	if resolve(direct, local) != directVersion || resolve(otherHost, x) != otherVersion || resolve(self, x) != selfVersion {
		t.Fatal("withdrawal crossed paths")
	}
	a.trust(a.consumer, first, x, true)
	if resolve(hosted, x) == version {
		t.Fatal("revived old authority")
	}
	a.request(a.consumer, "PATCH", account, `{"expectedRevision":2,"status":"suspended"}`, 200)
	resolve(hosted, "")
	resolve(self, "")
	a.request(a.consumer, "PATCH", account, `{"expectedRevision":3,"status":"active"}`, 200)
	if resolve(self, x) == selfVersion {
		t.Fatal("revived old account generation")
	}
	a.request(a.owner, "PUT", registration+"/audience", `{"expectedRevision":2,"audience":"ownerOnly"}`, 200)
	resolve(hosted, "")
	resolve(direct, "")
	a.request(a.owner, "PUT", registration+"/audience", `{"expectedRevision":3,"audience":"enrollable"}`, 200)
	resolve(hosted, "")
	resolve(direct, "")
	resolve(otherHost, x)
	if a.trust(a.consumer, first, x, true)["applicationIdentityId"] != local {
		t.Fatal("re-enrollment changed subject")
	}
	a.request(a.owner, "PATCH", registration, `{"expectedRevision":4,"enabled":false}`, 200)
	resolve(hosted, "")
	paused := a.request(a.consumer, "GET", path, "", 200)
	if paused["available"] != false || paused["enabled"] != true {
		t.Fatal("suspension should preserve trust without allowing use", paused)
	}
	a.request(a.consumer, "PUT", path, fmt.Sprintf(`{"expectedReview":%q,"enabled":false}`, paused["review"]), 200)
	a.request(a.owner, "PATCH", registration, `{"expectedRevision":5,"enabled":true}`, 200)
	resolve(hosted, "")
	resolve(otherHost, x)
	a.trust(a.owner, first, "", true)
	a.request(a.owner, "PATCH", registration, `{"expectedRevision":6,"enabled":false}`, 200)
	a.request(a.owner, "PATCH", registration, `{"expectedRevision":7,"retire":true}`, 200)
	if a.request(a.owner, "GET", serviceAccessPath(a.owner.OrganizationID, first, ""), "", 200)["enabled"] != false {
		t.Fatal("retiring a paused application left owner service access enabled")
	}
	a.request(a.consumer, "PATCH", account, `{"expectedRevision":4,"status":"retired"}`, 200)
	resolve(otherHost, "")
	resolve(self, "")
}
