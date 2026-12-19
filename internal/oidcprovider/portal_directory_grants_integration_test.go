//go:build integration

package oidcprovider

import (
	"fmt"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestPortalDirectoryGrants(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		customer, direct := customerAdministration(t, f)
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		own, other := "organizations/"+f.member.OrganizationID, "organizations/"+f.otherMember.OrganizationID
		regs, list := own+"/oidc-applications", own+"/directory-grants"
		register := func() string {
			t.Helper()
			created := call("POST", regs, `{"displayName":"Reader","clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, 200)
			return created["application"].(map[string]any)["clientId"].(string)
		}
		first, second := register(), register()
		a, b := list+"/"+first, list+"/"+second
		if initial := call("GET", a, "", 200); initial["revision"] != float64(0) || initial["reason"] != "notGranted" {
			t.Fatal("expected an unconfigured application")
		}
		for _, path := range []string{other + "/directory-grants", other + "/directory-grants/" + first} {
			call("GET", path, "", 403)
			direct("GET", path, "", 403)
		}
		call("GET", list+"?status=active&status=inactive", "", 400)
		call("GET", list+"?limit=101", "", 400)
		const body = `{"expectedRevision":0,"memberAccess":"read","groupDirectoryRead":false,"enrollmentRead":true}`
		portalAction(t, f, portal, "PUT", a, "stale", body, 403)
		call("PUT", a, `{"expectedRevision":0,"memberAccess":"read","groupDirectoryRead":false,"enrollmentRead":true,"administrator":true}`, 400)
		view := call("PUT", a, body, 200)
		if !reflect.DeepEqual(view, direct("GET", a, "", 200)) {
			t.Fatal("different grant responses")
		}
		direct("PUT", b, body, 200)
		page := call("GET", list+"?permission=enrollmentRead&limit=1", "", 200)
		next := call("GET", list+"?permission=enrollmentRead&limit=1&after="+page["nextAfter"].(string), "", 200)
		if reflect.DeepEqual(page["items"], next["items"]) || next["nextAfter"] != nil {
			t.Fatal("duplicate names must have separate pages")
		}
		direct("PUT", a, `{"expectedRevision":1,"memberAccess":"lookup","groupDirectoryRead":false,"enrollmentRead":false}`, 200)
		call("PUT", a, `{"expectedRevision":1,"memberAccess":"read","groupDirectoryRead":false,"enrollmentRead":false}`, 409)
		current := call("GET", list+"?permission=lookup&status=active&clientId="+first, "", 200)["items"].([]any)
		if len(current) != 1 || !reflect.DeepEqual(current[0], direct("GET", a, "", 200)) {
			t.Fatal("stale edit overwrote concurrent change")
		}
		events, err := f.store.ManagementEvents(t.Context(), f.member.OrganizationID, "", 0)
		if err != nil || len(events) < 3 || events[0].Actor != f.member.ID || events[0].Snapshot.CallingClientID != customer ||
			events[2].Actor != f.member.ID || events[2].Snapshot.CallingClientID == customer || events[2].Snapshot.CallingClientID == "" ||
			events[0].Snapshot.RequestID == events[2].Snapshot.RequestID || events[2].Links.ApplicationID != first {
			t.Fatal("directory changes must identify the administrator, caller and request", err)
		}
		call("PUT", regs+"/"+first+"/status", `{"expectedRevision":1,"enabled":false}`, 200)
		disabled := call("GET", list+"?status=inactive", "", 200)["items"].([]any)[0].(map[string]any)
		if disabled["reason"] != "clientDisabled" || disabled["effective"].(map[string]any)["memberAccess"] != "none" {
			t.Fatal("unavailable rights reported as effective")
		}
		call("PUT", a, `{"expectedRevision":2,"memberAccess":"none","groupDirectoryRead":false,"enrollmentRead":false}`, 200)
		if len(call("GET", list+"?clientId="+first, "", 200)["items"].([]any)) != 0 {
			t.Fatal("revocation missing from list")
		}
		csrf = consumingPortal(t, f, portal, csrf)
		path := other + "/directory-grants/" + second
		call("GET", path, "", 404)
		use := other + "/oidc-applications/" + second
		call("PUT", use+"/enablement", `{"enabled":true}`, 200)
		activation := call("GET", path, "", 200)["activationId"]
		group := call("POST", other+"/groups", `{"displayName":"Visible"}`, 200)
		call("PUT", use+"/group-visibility", fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[%q]}`, activation, group["id"]), 200)
		grant := func(revision int) string {
			return fmt.Sprintf(`{"expectedRevision":0,"expectedActivationId":%q,"memberAccess":"lookup","groupDirectoryRead":true,"expectedGroupSelectionRevision":%d}`, activation, revision)
		}
		call("PUT", path, grant(1), 409)
		result := call("PUT", path, grant(2), 200)
		if result["selectedGroupCount"] != float64(1) || result["configured"].(map[string]any)["enrollmentRead"] != nil {
			t.Fatal("wrong consumer grant")
		}
	})
}

func TestPortalDirectoryDecisions(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		owner, consumer := f.member.OrganizationID, f.otherMember.OrganizationID
		regs := "organizations/" + owner + "/oidc-applications"
		list := "organizations/" + consumer + "/directory-grants"
		pending := func() string {
			t.Helper()
			reg := call("POST", regs, `{"displayName":"Historical","clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, 200)
			id := reg["application"].(map[string]any)["clientId"].(string)
			evidence := identity.DirectoryPreflightPair{OrganizationID: consumer, ClientID: id, OwnerOrganizationID: owner,
				MemberRead:         identity.DirectoryDisposition{Status: "pendingReview", Reason: "notEnrolled"},
				GroupDirectoryRead: identity.DirectoryDisposition{Status: "inactive", Reason: "notGranted"},
				EnrollmentRead:     identity.DirectoryDisposition{Status: "inactive", Reason: "notGranted"}}
			_, err := f.store.Database().Exec(t.Context(), `WITH history AS (
 INSERT INTO directory_grant_migrations(organization_id,client_id,source_version,snapshot,pending_review) VALUES ($1,$2,58,$3,true)
 ) INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision,directory_revision)
 VALUES(gen_random_uuid(),$1,$2,false,1,1)`, consumer, id, evidence)
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		enroll, grant, disabled := pending(), pending(), pending()
		call("PUT", regs+"/"+disabled+"/status", `{"expectedRevision":1,"enabled":false}`, 200)
		csrf = consumingPortal(t, f, portal, csrf)
		if len(call("GET", list+"?status=pendingReview", "", 200)["items"].([]any)) != 3 {
			t.Fatal("pending list")
		}
		resolve := func(id, body string, want int) map[string]any {
			t.Helper()
			return call("POST", list+"/"+id+"/migration-decisions", body, want)
		}
		const join = `{"expectedRevision":1,"decision":"enroll","memberAccess":"lookup","signInPolicy":"block"}`
		resolve(disabled, join, 403)
		resolve(disabled, `{"expectedRevision":1,"decision":"revoke","memberAccess":"none"}`, 400)
		resolve(disabled, `{"expectedRevision":1,"decision":"revoke"}`, 200)
		resolve(enroll, `{"expectedRevision":1,"decision":"enroll","memberAccess":"lookup","signInPolicy":"allow"}`, 400)
		view := resolve(enroll, join, 200)
		if view["signInPolicy"] != "block" || view["effective"].(map[string]any)["memberAccess"] != "lookup" || view["pending"] != nil {
			t.Fatal("unsafe enrollment")
		}
		events, err := f.store.ManagementEvents(t.Context(), consumer, "", 0)
		if err != nil || len(events) == 0 || events[0].Actor != f.otherMember.ID ||
			events[0].Action != "oidc.application.directoryGrant.enroll" || events[0].Links.ApplicationID != enroll ||
			events[0].Snapshot.CallingClientID == "" || events[0].Snapshot.RequestID == "" {
			t.Fatal("missing enrollment decision audit", err)
		}
		resolve(enroll, join, 409)
		use := "organizations/" + consumer + "/oidc-applications/" + grant
		call("PUT", use+"/enablement", `{"enabled":true}`, 200)
		call("PUT", use+"/sign-in-policy", `{"policy":"allow"}`, 200)
		resolve(grant, join, 409)
		revision := call("GET", list+"/"+grant, "", 200)["revision"]
		view = resolve(grant, fmt.Sprintf(`{"expectedRevision":%.0f,"decision":"grant","memberAccess":"read"}`, revision), 200)
		if view["signInPolicy"] != "allow" || view["effective"].(map[string]any)["memberAccess"] != "read" {
			t.Fatal("changed separate policy")
		}
	})
}
