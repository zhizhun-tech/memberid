//go:build integration

package oidcprovider

import (
	"fmt"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
)

func TestGroupDirectoryIndependentOfAPIScopePolicy(t *testing.T) {
	f := newAccessFixture(t)
	f.updateClient(exampleClientID, func(c *config.Client) { c.ClientCredentials = true })
	org := f.member.OrganizationID
	base := "/api/v1/organizations/" + org
	resource := f.register(org, "https://catalog.example.test")
	f.decide(org, resource.ID, bothAPIScopes, 200)
	group := f.manage("POST", base+"/groups", `{"displayName":"Editors"}`, 200)["id"].(string)
	f.manage("PUT", base+"/groups/"+group+"/members/"+f.member.ID, `{"revision":1}`, 200)
	f.selectScope(org, resource, "read", nil, []string{group})
	scope := resource.ScopeToken("read")
	form := apiCodeForm(f.apiCode(f.member, scope, resource.ResourceURI))
	token, _ := f.selectToken(form, resource.ResourceURI, "", scope)
	reader := directoryReader{t: t, http: f.server.Client(), issuer: f.server.URL, org: org, client: exampleClientID, secret: f.secret}
	directory := "/Groups/" + group
	reader.request(token, "GET", directory, "", 401)
	grant := base + "/directory-grants/" + exampleClientID
	f.manage("PUT", grant, `{"expectedRevision":0,"enrollmentRead":false,"memberAccess":"none","groupDirectoryRead":true,"expectedGroupSelectionRevision":1}`, 200)
	app := reader.token("memberid.groups.read")
	reader.request(app, "GET", directory, "", 404)
	path := base + "/oidc-applications/" + exampleClientID + "/group-visibility"
	visibility := f.manage("GET", path, "", 200)
	f.manage("PUT", path, fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[%q]}`, visibility["activationId"], group), 200)
	f.selectScope(org, resource, "read", nil, nil)
	reader.request(app, "GET", directory, "", 200)
}
