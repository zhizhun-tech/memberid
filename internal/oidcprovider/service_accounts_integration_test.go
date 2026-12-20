//go:build integration

package oidcprovider

import (
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestServiceAccountLifecycle(t *testing.T) {
	f, managementStore := newServiceFixture(t, false, identity.Initialize, true)
	ctx := t.Context()
	owner, other := f.member.OrganizationID, f.otherMember.OrganizationID
	if err := f.store.SetAdministrator(ctx, identity.OperatorPrincipal(), owner, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	m := managementFixture(t, f, managementStore, new(testDingTalk), new(testFeishu))
	m.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + owner + "/service-accounts"
	foreign := "/api/v1/organizations/" + other + "/service-accounts"
	const create = `{"displayName":"Scanner","creationKey":"11111111-1111-4111-8111-111111111111"}`
	m.request("POST", foreign, create, 403)
	m.request("POST", base, `{"displayName":"Scanner"}`, 400)
	m.request("POST", base, `{"displayName":"Scanner","creationKey":"invalid"}`, 400)
	a := m.request("POST", base, create, 200)
	id := a["id"].(string)
	item := base + "/" + id
	if a["status"] != "active" || a["organizationId"] != owner || a["revision"] != float64(1) {
		t.Fatal(a)
	}
	m.request("GET", foreign+"/"+id, "", 403)
	m.request("GET", base+"/"+f.member.ID, "", 404)
	m.request("POST", base, `{"displayName":"Other","creationKey":"11111111-1111-4111-8111-111111111111"}`, 409)
	var separate bool
	if err := f.store.Database().QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM members WHERE id=$1)
 AND NOT EXISTS(SELECT FROM oidc_clients WHERE client_id=$1)
 AND NOT EXISTS(SELECT FROM management_application_identities WHERE id=$1)
 AND EXISTS(SELECT FROM resource_ids WHERE id=$1 AND kind='serviceAccount' AND NOT retired)`, id).Scan(&separate); err != nil || !separate {
		t.Fatal("subject isolation", err)
	}
	m.request("PATCH", item, `{"expectedRevision":1,"displayName":"Room one","status":"suspended"}`, 400)
	m.request("PATCH", item, `{"expectedRevision":1,"status":"suspended"}`, 200)
	m.request("PATCH", item, `{"expectedRevision":1,"status":"active"}`, 409)
	resumed := m.request("PATCH", item, `{"expectedRevision":2,"status":"active"}`, 200)
	if resumed["id"] != id || resumed["lifecycleRevision"] != float64(3) {
		t.Fatal(resumed)
	}
	m.request("PATCH", item, `{"expectedRevision":3,"status":"retired"}`, 200)
	m.request("PATCH", item, `{"expectedRevision":4,"status":"active"}`, 409)
	m.request("PATCH", item, `{"expectedRevision":4,"displayName":"New"}`, 409)
	if a := m.request("POST", base, create, 200); a["id"] != id || a["status"] != "retired" {
		t.Fatal("creation replay", a)
	}
	if err := f.store.Database().QueryRow(ctx, "SELECT retired FROM resource_ids WHERE id=$1", id).Scan(&separate); err != nil || !separate {
		t.Fatal("reservation", err)
	}
	replacement := m.request("POST", base, `{"displayName":"Scanner","creationKey":"22222222-2222-4222-8222-222222222222"}`, 200)
	if replacement["id"] == id || replacement["status"] != "active" {
		t.Fatal(replacement)
	}
	if len(m.request("GET", base, "", 200)["items"].([]any)) != 2 {
		t.Fatal("missing history")
	}
	if m.request("GET", item, "", 200)["status"] != "retired" {
		t.Fatal("retirement lost")
	}
	ageManagementLogin(t, f)
	m.request("GET", item, "", 200)
	m.request("POST", base, create, 401)
	m.request("PATCH", base+"/"+replacement["id"].(string), `{"expectedRevision":1,"status":"suspended"}`, 401)
}
