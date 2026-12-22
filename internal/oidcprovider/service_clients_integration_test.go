//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestDirectServiceClient(t *testing.T) {
	f, management := newServiceFixture(t, false, identity.Initialize, true)
	owner := f.member.OrganizationID
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), owner, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	m := managementFixture(t, f, management, new(testDingTalk), new(testFeishu))
	m.signIn(f, f.member.ID)
	org := "/api/v1/organizations/" + owner
	base := org + "/service-accounts"
	a := m.request("POST", base, `{"displayName":"Scanner","creationKey":"11111111-1111-4111-8111-111111111111"}`, 200)
	id := a["id"].(string)
	item := base + "/" + id
	change := func(rev int, act string, want int) map[string]any {
		t.Helper()
		return m.request("PATCH", item, fmt.Sprintf(`{"expectedRevision":%d,"clientAction":%q}`, rev, act), want)
	}
	m.request("PATCH", item, `{"expectedRevision":1,"clientAction":"register","status":"suspended"}`, 400)
	first := change(1, "register", 200)
	client := first["clientId"].(string)
	if client == id || first["clientStatus"] != "active" || first["clientRevision"] != float64(1) || first["id"] != id {
		t.Fatal(first)
	}
	if _, err := f.store.OIDCClient(t.Context(), client); err != identity.ErrNotFound {
		t.Fatal("account registered as application", err)
	}
	m.request("PATCH", org+"/oidc-applications/"+client, `{"expectedRevision":1,"enabled":false}`, 404)
	for _, prompt := range []string{"login", "consent", "none"} {
		response, _ := f.authorization(client, "openid", url.Values{"prompt": {prompt}})
		if response.header.Get("Location") != "" || response.status < 400 || response.status >= 500 {
			t.Fatalf("interactive %s returned %d", prompt, response.status)
		}
	}
	f.status(f.exchange(client, "invalid", "invalid"), 401)
	change(1, "register", 409)
	change(2, "register", 409)
	change(2, "disable", 200)
	if enabled := change(3, "enable", 200); enabled["clientId"] != client || enabled["lifecycleRevision"] != float64(1) {
		t.Fatal(enabled)
	}
	change(4, "retire", 200)
	change(5, "enable", 409)
	replacement := change(5, "register", 200)
	if replacement["clientId"] == client || replacement["id"] != id {
		t.Fatal(replacement)
	}
	change(2, "disable", 409)
	m.request("PATCH", item, `{"expectedRevision":6,"status":"suspended"}`, 200)
	m.request("PATCH", item, `{"expectedRevision":7,"status":"retired"}`, 200)
	change(8, "register", 409)
	var reserved int
	if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*) FROM resource_ids WHERE id IN ($1,$2) AND retired AND kind='serviceClient'", client, replacement["clientId"]).Scan(&reserved); err != nil || reserved != 2 {
		t.Fatal(reserved, err)
	}
}

func TestIndependentApplicationRegistrations(t *testing.T) {
	f, management := newServiceFixture(t, false, identity.Initialize, true)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	owner, foreign := f.member.OrganizationID, f.otherMember.OrganizationID
	if err := f.store.SetAdministrator(ctx, op, owner, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	m := managementFixture(t, f, management, new(testDingTalk), new(testFeishu))
	m.signIn(f, f.member.ID)
	path := "/api/v1/organizations/" + owner + "/oidc-applications"
	create := fmt.Sprintf(`{"displayName":"Catalog","redirectUris":[%q]}`, callback)
	first, second := m.request("POST", path, create, 200), m.request("POST", path, create, 200)
	a, b := first["application"].(map[string]any)["clientId"].(string), second["application"].(map[string]any)["clientId"].(string)
	if a == b || first["clientSecret"] == second["clientSecret"] {
		t.Fatal("shared registration")
	}
	m.request("PATCH", "/api/v1/organizations/"+foreign+"/oidc-applications/"+a, `{"expectedRevision":1,"retire":true}`, 403)
	m.request("POST", path+"/"+a+"/rotate-secret", `{"expectedRevision":1}`, 200)
	m.request("PATCH", path+"/"+a, `{"expectedRevision":1,"retire":true}`, 409)
	m.request("PATCH", path+"/"+a, `{"expectedRevision":2,"enabled":true,"retire":true}`, 400)
	m.request("PATCH", path+"/"+a, `{"expectedRevision":2,"enabled":false}`, 200)
	uses := "/api/v1/organizations/" + owner + "/oidc-application-uses/"
	m.request("GET", uses+a, "", 200)
	retired := m.request("PATCH", path+"/"+a, `{"expectedRevision":3,"retire":true}`, 200)["application"].(map[string]any)
	if retired["enabled"] != false || retired["retired"] != true || retired["clientId"] != a {
		t.Fatal(retired)
	}
	m.request("PATCH", path+"/"+a, `{"expectedRevision":4,"enabled":true}`, 409)
	m.request("GET", uses+a, "", 404)
	m.request("GET", uses+b, "", 200)
	m.request("POST", path+"/"+a+"/rotate-secret", `{"expectedRevision":4}`, 409)
	if r, err := f.store.OIDCClient(ctx, b); err != nil || !r.Enabled || r.Revision != 1 || r.Retired {
		t.Fatal("unrelated registration changed", err)
	}
	f.secret = second["clientSecret"].(string)
	page, verifier := f.loginPage(b, "openid")
	if strings.Contains(page.body, `id="phone"`) {
		page = f.verifyPhone(page)
	}
	f.status(f.exchange(b, f.complete(page, f.member.ID), verifier), 200)
	events, err := json.Marshal(m.request("GET", "/api/v1/events?organizationId="+owner, "", 200))
	if err != nil || !strings.Contains(string(events), "oidc.application.delete") || !strings.Contains(string(events), a) || strings.Contains(string(events), f.secret) {
		t.Fatal("retirement history", err)
	}
}
