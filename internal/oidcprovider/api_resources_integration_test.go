//go:build integration

package oidcprovider

import (
	"fmt"
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestManagementAPIResourceRegistration(t *testing.T) {
	f := newFixture(t)
	owner := f.member.OrganizationID
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), owner, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + owner + "/api-resources"
	other := "/api/v1/organizations/" + f.otherMember.OrganizationID + "/api-resources"
	const body = `{"resourceUri":"https://reports.example.test/v1","displayName":"Reports","scopes":[{"name":"read","description":"Read reports"},{"name":"write","description":"Write reports"}]}`
	server.call("POST", base, "invalid", body, 401)
	server.request("POST", other, body, 403)
	resource := server.request("POST", base, body, 200)
	id := resource["id"].(string)
	if resource["ownerOrganizationId"] != owner || len(resource["scopes"].([]any)) != 2 {
		t.Fatal(resource)
	}
	server.request("POST", base, body, 409)
	server.request("GET", other+"/"+id, "", 403)
	if len(server.request("GET", base, "", 200)["items"].([]any)) != 1 {
		t.Fatal("missing registration")
	}
	item := base + "/" + id
	readID := resource["scopes"].([]any)[0].(map[string]any)["id"].(string)
	writeID := resource["scopes"].([]any)[1].(map[string]any)["id"].(string)
	if !identity.ParseKey[identity.APIScope](readID).Valid() || !identity.ParseKey[identity.APIScope](writeID).Valid() || readID == writeID {
		t.Fatal("invalid permission identities", resource)
	}
	server.request("PATCH", item, fmt.Sprintf(`{"expectedRevision":1,"displayName":"Published","scopes":[{"id":%q,"name":"read","description":"Wrong identity"}]}`, writeID), 409)
	server.request("PATCH", item, `{"expectedRevision":1,"resourceUri":"https://changed.example.test"}`, 400)
	server.request("PATCH", item, `{"expectedRevision":1,"clientId":"example-web"}`, 400)
	server.request("PATCH", item, `{"expectedRevision":1,"displayName":"Published","scopes":[{"name":"read","description":"Read public reports"}]}`, 200)
	r, _ := f.authorization(exampleClientID, "openid "+id+"/read", url.Values{"resource": {resource["resourceUri"].(string)}})
	redirect, err := url.Parse(r.header.Get("Location"))
	if err != nil || (redirect.Query().Get("error") != "invalid_target" && redirect.Query().Get("error") != "invalid_scope") {
		t.Fatalf("registration granted access: HTTP %d %v", r.status, redirect)
	}
	const disable = `{"expectedRevision":2,"enabled":false}`
	server.request("PATCH", other+"/"+id, disable, 403)
	server.request("PATCH", item, disable, 200)
	got := server.request("GET", item, "", 200)
	if got["enabled"] != false || got["displayName"] != "Published" || got["revision"] != float64(3) || len(got["scopes"].([]any)) != 1 {
		t.Fatal(got)
	}
	if got["scopes"].([]any)[0].(map[string]any)["id"] != readID {
		t.Fatal("description edit or status update changed scope identity")
	}
	restore := `{"expectedRevision":3,"displayName":"Published","scopes":[%s,{"id":%q,"name":"read","description":"Read"}]}`
	server.request("PATCH", item, fmt.Sprintf(restore, fmt.Sprintf(`{"id":%q,"name":"write","description":"Write"}`, writeID), readID), 409)
	updated := server.request("PATCH", item, fmt.Sprintf(restore, `{"name":"write","description":"Write"}`, readID), 200)
	scopes := updated["scopes"].([]any)
	newID := scopes[0].(map[string]any)["id"].(string)
	if !identity.ParseKey[identity.APIScope](newID).Valid() || newID == writeID || scopes[1].(map[string]any)["id"] != readID {
		t.Fatal("recreation or reorder did not preserve the right identities", scopes)
	}
}
