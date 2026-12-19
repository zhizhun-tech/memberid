//go:build integration

package oidcprovider

import (
	"reflect"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestPeopleV1(t *testing.T) {
	m := newManagementTest(t)
	f, call := m.f, m.call
	ctx, op := t.Context(), identity.OperatorPrincipal()
	root, idToken := m.authorize(m.platform)
	if err := f.store.SetAdministrator(ctx, op, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	local, _ := m.authorize(f.member)
	const orgs = "/api/v1/organizations"
	org := orgs + "/" + f.member.OrganizationID
	members := org + "/members"
	foreign := orgs + "/" + f.otherMember.OrganizationID
	call("GET", orgs, idToken, "", 401)
	call("GET", foreign, local, "", 403)
	call("GET", members+"/"+f.otherMember.ID, local, "", 404)
	call("GET", "/api/v1/members", local, "", 403)
	call("GET", "/api/v1/members?limit=1&administrator=yes", root, "", 200)
	if page := call("GET", orgs+"?limit=1", local, "", 200); len(page["items"].([]any)) != 1 || page["nextAfter"] != nil {
		t.Fatal("organization scope")
	}
	if _, ok := call("GET", org, local, "", 200)["slug"]; ok {
		t.Fatal("slug returned by default")
	}
	if _, ok := call("GET", org+"?view=detail", local, "", 200)["slug"]; !ok {
		t.Fatal("missing slug")
	}
	created := call("POST", orgs, root, `{"displayName":"Independent"}`, 201)
	standalone := orgs + "/" + created["id"].(string)
	call("GET", standalone+"/enrollment", root, "", 404)
	call("PATCH", standalone, root, `{"displayName":"Renamed"}`, 200)
	call("PUT", standalone+"/login-slug", root, `{"expectedSlug":"","slug":"independent"}`, 200)
	call("PUT", standalone+"/login-slug", root, `{"expectedSlug":"","slug":"other"}`, 409)
	const enroll = "/api/v1/organization-enrollments"
	enrollment := `{"idempotencyKey":"` + newID() + `","displayName":"Enrolled","authenticationFactorId":"` + m.factor.ID + `"}`
	call("POST", enroll, local, enrollment, 403)
	receipt := call("POST", enroll, root, enrollment, 200)
	if !reflect.DeepEqual(receipt, call("POST", enroll, root, enrollment, 200)) || !reflect.DeepEqual(receipt, call("GET", orgs+"/"+receipt["organizationId"].(string)+"/enrollment", root, "", 200)) {
		t.Fatal("enrollment changed on replay")
	}

	for _, query := range []string{"?limit=0", "?limit=101", "?q=x&q=y", "?view=detail", "?other=true", "?after=invalid"} {
		call("GET", members+query, local, "", 400)
	}
	for _, body := range []string{`{"id":"` + newID() + `","displayName":"Denied"}`, `{"displayName":null}`, `{"DisplayName":"Denied"}`, `{"displayName":"X","displayName":"Y"}`} {
		call("POST", members, local, body, 400)
	}
	person := call("POST", members, local, `{"displayName":"Selected"}`, 201)
	path := members + "/" + person["id"].(string)
	if !reflect.DeepEqual(person, call("GET", path, local, "", 200)) {
		t.Fatal("unexpected Member expansion")
	}
	detail := call("GET", path+"?view=detail", local, "", 200)
	for _, key := range []string{"bindings", "administratorIds", "email", "lifecycle"} {
		if detail[key] == nil || person[key] != nil {
			t.Fatal("incorrect detail boundary", key)
		}
	}
	filter := members + "?q=Selected&status=active&administrator=no&limit=1"
	page := call("GET", filter, local, "", 200)
	if len(page["items"].([]any)) != 1 || page["administratorIds"] != nil {
		t.Fatal("unexpected filter or disclosure")
	}
	if ids := call("GET", filter+"&view=assignments", local, "", 200)["administratorIds"].([]any); len(ids) != 1 || ids[0] != f.member.ID {
		t.Fatal("assignment projection")
	}
	updateID := newID()
	update := path + "/updates/" + updateID
	const change = `{"displayName":"Accepted"}`
	first := call("PUT", path+"/updates/"+strings.ToUpper(updateID), local, change, 201)
	call("PATCH", path, local, `{"displayName":"Current"}`, 200)
	if !reflect.DeepEqual(first, call("PUT", update, local, change, 200)) || !reflect.DeepEqual(first, call("GET", update, local, "", 200)) {
		t.Fatal("update receipt changed")
	}
	call("PUT", update, local, `{"manualBlocked":true}`, 409)
	if call("GET", path, local, "", 200)["displayName"] != "Current" {
		t.Fatal("retry changed the Member")
	}
	call("GET", path+"/email", local, "", 200)
	const email = `{"revision":0,"address":"member@example.test"}`
	call("PUT", path+"/email", local, email, 200)
	call("PUT", path+"/email", local, email, 409)
	call("GET", path+"/lifecycle", local, "", 200)
	call("POST", path+"/lifecycle/preview", local, `{"action":"correct","groupIds":[],"clientIds":[]}`, 409)
	call("PUT", path+"/lifecycle", local, `{"action":"assign","authority":"local"}`, 400)

	if _, err := f.store.Database().Exec(ctx, "UPDATE members SET external_departure=true,manual_block=true WHERE id=$1", person["id"]); err != nil {
		t.Fatal(err)
	}
	preview := call("POST", path+"/lifecycle/preview", local, `{"action":"rehire"}`, 200)
	call("PUT", path+"/lifecycle", local, `{"action":"rehire","confirmation":"stale"}`, 409)
	call("PUT", path+"/lifecycle", local, `{"action":"rehire","confirmation":"`+preview["confirmation"].(string)+`"}`, 200)
	if restored := call("GET", path+"/lifecycle", local, "", 200); restored["departed"] != false || restored["manualBlock"] != true {
		t.Fatal("manual block lost during rehire")
	}
	call("PATCH", path, local, `{"manualBlocked":false}`, 200)
	call("PUT", path+"/login-name", root, `{"expectedUsername":"","username":"selected"}`, 200)
	call("PUT", path+"/login-name", root, `{"expectedUsername":"","username":"stale"}`, 409)
	call("POST", path+"/password", local, `{"username":"selected"}`, 403)
	password := call("POST", path+"/password", root, `{"username":"selected"}`, 200)
	if reset := call("POST", path+"/password/reset", root, `{}`, 200); password["password"] == nil || reset["password"] == password["password"] {
		t.Fatal("password rotation")
	}
	call("PUT", path+"/administrator", root, `{"enabled":true}`, 200)
	call("PUT", members+"/"+f.member.ID+"/administrator", local, `{"enabled":false}`, 403)
	call("PUT", path+"/administrator", root, `{"enabled":false}`, 200)
	if events, err := f.store.ManagementEvents(ctx, f.member.OrganizationID, person["id"].(string), 0); err != nil || len(events) == 0 || events[0].Actor != m.platform.ID || events[0].Snapshot.CallingClientID != m.clientID {
		t.Fatal("missing client attribution", err)
	}

	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+12025550144")
	if err != nil {
		t.Fatal(err)
	}
	call("GET", "/api/v1/factors/"+factor.ID, local, "", 403)
	call("GET", "/api/v1/factors/"+factor.ID, root, "", 200)
	call("POST", path+"/bindings", root, `{"authenticationFactorId":"`+factor.ID+`"}`, 200)
	call("GET", path+"/bindings", local, "", 200)
	check := `{"authenticationFactorId":"` + factor.ID + `","authenticationFactorType":"phone","organizationId":"` + f.member.OrganizationID + `","memberId":"` + person["id"].(string) + `"}`
	if call("POST", "/api/v1/eligibility", root, check, 200)["eligible"] != true {
		t.Fatal("binding not eligible")
	}
	call("DELETE", path+"/bindings/"+factor.ID, root, "", 204)
	if call("POST", "/api/v1/eligibility", root, check, 200)["eligible"] != false {
		t.Fatal("revoked binding still eligible")
	}

	self := members + "/" + f.member.ID
	call("GET", self+"/sign-in-checks?includeAccess=true", local, "", 400)
	call("GET", self+"/sign-in-checks?applicationId="+exampleClientID+"&includeAccess=true", local, "", 200)
	grants := call("GET", self+"/grants?limit=1", local, "", 200)["items"].([]any)
	grant := grants[0].(map[string]any)["id"].(string)
	scopes := "/grants/" + grant + "/api-scopes"
	call("GET", path+scopes, local, "", 404)
	if result := call("GET", self+scopes, local, "", 200); result["status"] != "checked" || result["resources"] == nil {
		t.Fatal("expected checked scope evidence", result)
	}

	// Removing the sole administrator requires the exact reviewed impact.
	const revoke = `{"enabled":false}`
	review := call("PUT", self+"/administrator", root, revoke, 409)
	if review["code"] != "administrator_impact_required" {
		t.Fatal("missing impact")
	}
	call("GET", members, local, "", 200)
	call("PUT", self+"/administrator", root, revoke, 200, review["impact"].(map[string]any)["confirmation"].(string))
	call("GET", members, local, "", 403)
	call("PUT", update, local, change, 403)
	call("GET", update, root, "", 200)
}
