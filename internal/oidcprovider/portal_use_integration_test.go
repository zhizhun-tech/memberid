//go:build integration

package oidcprovider

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Switch through the actual OIDC flow so the consumer never inherits the
// publisher's token, cookie, permissions or view of registration details.
func consumingPortal(t *testing.T, f *fixture, portal *httptest.Server, csrf string) string {
	t.Helper()
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.otherMember.OrganizationID, f.otherMember.ID, true); err != nil {
		t.Fatal(err)
	}
	start := portalAction(t, f, portal, "POST", "identity-switch", csrf, `{"memberId":"`+f.otherMember.ID+`"}`, 200)
	callback := switchCallback(t, f, start["authorizationUrl"].(string))
	r := f.call(f.browser, "GET", callback, nil, nil)
	f.status(r, 303)
	ref := strings.TrimPrefix(r.header.Get("Location"), "/#finish=")
	portalAction(t, f, portal, "POST", "complete", csrf, `{"state":"`+ref+`"}`, 200)
	view := jsonObject(t, f.call(f.browser, "GET", portal.URL+"/bff/v1/session", nil, nil))
	if view["actor"].(map[string]any)["memberId"] != f.otherMember.ID || view["csrf"] == csrf {
		t.Fatal("wrong actor")
	}
	return view["csrf"].(string)
}

type applicationCall func(string, string, string, int) map[string]any

func portalPolicies(t *testing.T, call applicationCall, path, member string) {
	t.Helper()
	auth := path + "/authentication-policy"
	call("GET", auth, "", 200)
	call("PUT", auth, `{"methods":["phone"],"publisherMethods":["phone"]}`, 403)
	call("PUT", auth, `{"methods":["phone"],"publisherMethods":["password","phone","dingtalk","feishu"]}`, 200)
	admission := path + "/member-admission"
	rule := call("GET", admission, "", 200)
	body := fmt.Sprintf(`{"revision":1,"activationId":%q,"mode":"selected","memberIds":[%q],"groupIds":[]}`, rule["activationId"], member)
	call("PUT", admission, body, 200)
	call("PUT", admission, body, 409)
	if call("GET", admission+"/members/"+member, "", 200)["direct"] != true {
		t.Fatal("missing admission")
	}
}

func TestPortalOIDCUse(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		owner := "organizations/" + f.member.OrganizationID + "/oidc-applications"
		consumer := "organizations/" + f.otherMember.OrganizationID
		created := call("POST", owner, `{"displayName":"Workspace","redirectUris":["https://rp.example.test/cb"]}`, 200)
		id := created["application"].(map[string]any)["clientId"].(string)
		path := consumer + "/oidc-applications/" + id
		uses := consumer + "/oidc-application-uses"
		call("PUT", path+"/enablement", `{"enabled":true}`, 403)
		call("PUT", path+"/email-sharing", `{"policy":"organization"}`, 403)
		if call("GET", owner+"/"+id+"/email-sharing", "", 200)["policy"] != "member" {
			t.Fatal("wrong owner email policy")
		}
		call("PUT", owner+"/"+id+"/audience", `{"expectedRevision":1,"audience":"enrollable"}`, 200)
		csrf = consumingPortal(t, f, portal, csrf)
		call("GET", owner, "", 403)
		call("POST", path+"/rotate-secret", `{"expectedRevision":2}`, 404)
		app := call("GET", uses+"/"+id, "", 200)
		if app["use"] != "available" || app["ownerOrganizationId"] != f.member.OrganizationID || app["clientSecret"] != nil {
			t.Fatal("wrong enrollment view")
		}
		call("GET", consumer+"/oidc-sign-in-policy", "", 200)
		call("PUT", consumer+"/oidc-sign-in-policy", `{"allowEnrolledExternal":false}`, 200)
		call("PUT", path+"/enablement", `{"enabled":true}`, 200)
		call("GET", uses, "", 200)
		if call("GET", path+"/sign-in-policy", "", 200)["signInAllowed"] != false {
			t.Fatal("ignored sign-in default")
		}
		check := consumer + "/applications/" + id + "/configuration-check"
		if blocked := call("GET", check, "", 200); blocked["blockers"].([]any)[0] != "organizationPolicy" || blocked["permissions"] != nil {
			t.Fatal(blocked)
		}
		call("PUT", path+"/sign-in-policy", `{"policy":"allow"}`, 200)
		if corrected := call("GET", check, "", 200); len(corrected["blockers"].([]any)) != 0 || corrected["permissions"] == nil {
			t.Fatal(corrected)
		}
		portalPolicies(t, call, path, f.otherMember.ID)
		email := path + "/email-sharing"
		call("PUT", email, `{"policy":"unknown"}`, 400)
		call("PUT", email, `{"policy":"organization"}`, 200)
		if call("GET", email, "", 200)["policy"] != "organization" {
			t.Fatal("email sharing decision missing")
		}
		call("PUT", email, `{"policy":"organization"}`, 200)
		var events int
		if err := f.store.Database().QueryRow(t.Context(), `SELECT count(*) FROM management_events
 WHERE action='oidc.application.emailSharing.update' AND organization_id=$1
 AND changes->>'clientId'=$2 AND previous->>'policy'='member' AND changes->>'policy'='organization'`,
			identity.ParseKey[identity.Organization](f.otherMember.OrganizationID), id).Scan(&events); err != nil || events != 1 {
			t.Fatal("missing or repeated email sharing audit", err)
		}
		visibility := path + "/group-visibility"
		settings := call("GET", visibility, "", 200)
		write := fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[]}`, settings["activationId"])
		call("PUT", visibility, write, 200)
		call("PUT", path+"/enablement", `{"enabled":false}`, 200)
		call("GET", visibility, "", 404)
		call("GET", email, "", 404)
		call("PUT", path+"/enablement", `{"enabled":true}`, 200)
		call("PUT", visibility, write, 409)
		if call("GET", email, "", 200)["policy"] != "member" {
			t.Fatal("re-enrollment restored email preauthorization")
		}
	})
}
