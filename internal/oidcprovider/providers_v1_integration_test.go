//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestProvidersV1(t *testing.T) {
	ding := new(checkingDirectory)
	ding.check = func(_, _, _, query string) (dingtalk.DirectoryCheck, error) {
		if query != "Example" {
			t.Error("wrong sample query")
		}
		return dingtalk.DirectoryCheck{ApplicationToken: dingtalk.Observation{Status: "verified"}}, nil
	}
	fei := &testFeishu{jobNumber: "00123"}
	m := newManagementTestWithProviders(t, ding, fei)
	f, call := m.f, m.call
	ctx, op := t.Context(), identity.OperatorPrincipal()
	org := f.member.OrganizationID
	if err := f.store.SetAdministrator(ctx, op, org, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	root, _ := m.authorize(m.platform)
	local, _ := m.authorize(f.member)
	base := "/api/v1/organizations/" + org
	foreign := "/api/v1/organizations/" + f.otherMember.OrganizationID
	providers := base + "/providers"
	call("GET", foreign+"/providers", local, "", 403)
	call("GET", providers+"?unused=1", local, "", 400)
	call("GET", providers, local, "", 200)
	call("GET", base+"/dingtalk-application", local, "", 404)
	credentials := fmt.Sprintf(`{"corpId":"example-corp","clientId":"example-client","clientSecret":%q,"expectedRevision":0}`, config.RandomSecret())
	dingID := call("PUT", base+"/dingtalk-application", local, credentials, 200)["providerId"].(string)
	call("PUT", base+"/dingtalk-application", local, credentials, 409)
	call("GET", base+"/dingtalk-application", local, "", 200)
	update := `{"displayName":"Team","tenantId":"example-corp","clientId":"example-client","enabled":true,"expectedRevision":1}`
	dingPath := providers + "/dingtalk/" + dingID
	call("PUT", dingPath, local, update, 200)
	call("PUT", dingPath, local, update, 409)
	rotate := fmt.Sprintf(`{"corpId":"example-corp","clientId":"example-client","clientSecret":%q,"expectedRevision":2}`, config.RandomSecret())
	if rotated := call("PUT", base+"/dingtalk-application", root, rotate, 200); rotated["displayName"] != "Team" || rotated["enabled"] != true {
		t.Fatal("credential rotation changed presentation or activation")
	}
	create := fmt.Sprintf(`{"displayName":"Feishu","tenantId":"example-tenant","clientId":"cli_first","clientSecret":%q,"enabled":true,"usernameSource":"jobNumber"}`, config.RandomSecret())
	call("POST", foreign+"/providers/feishu", local, create, 403)
	feiID := call("POST", providers+"/feishu", local, create, 200)["id"].(string)
	feiPath := providers + "/feishu/" + feiID
	fei.revoked.Store(true)
	if result := call("POST", feiPath+"/check", local, "", 200); result["status"] != "denied" {
		t.Fatal("credential denial not reported")
	}
	fei.revoked.Store(false)
	call("POST", foreign+"/providers/feishu/"+feiID+"/check", local, "", 403)
	call("POST", foreign+"/providers/feishu/"+feiID+"/check", root, "", 404)
	for _, path := range []string{dingPath, feiPath} {
		if result := call("POST", path+"/check", local, "", 200); result["status"] != "accepted" {
			t.Fatal("credential check did not recover")
		}
		call("POST", path+"/directory-check", local, `{"query":"Example"}`, 200)
	}
	if list := call("GET", providers, root, "", 200); len(list["items"].([]any)) != 2 {
		t.Fatal("missing providers")
	}
	call("GET", base+"/directory/sources", local, "", 200)
	search := func(id string) string { return fmt.Sprintf(`{"providerId":%q,"query":"Example"}`, id) }
	ding.searchError = &dingtalk.DirectoryError{Operation: dingtalk.EmployeeSearch, Cause: dingtalk.ErrRateLimited}
	fault := call("POST", base+"/dingtalk-directory/search", local, search(dingID), 429)
	if fault["code"] != "provider_rate_limited" || fault["operation"] != "employeeSearch" || fault["requestReference"] == nil {
		t.Fatal("missing provider diagnostics")
	}
	ding.searchError = nil
	fei.searchError = &feishu.DirectoryError{Operation: "search", Cause: feishu.ErrPermissionDenied}
	fault = call("POST", base+"/feishu-directory/search", local, search(feiID), 403)
	if fault["code"] != "directory_permission_denied" || fault["operation"] != "search" {
		t.Fatal("directory permission denial not distinguished")
	}
	fei.searchError = &feishu.DirectoryError{Operation: "search", Cause: errors.New("private upstream error")}
	fault = call("POST", base+"/feishu-directory/search", local, search(feiID), 503)
	if fault["code"] != "provider_unavailable" || fault["operation"] != "search" || fault["title"] != "Service Unavailable" || len(fault) != 5 {
		t.Fatal("unexpected provider outage details")
	}
	fei.searchError = nil

	beforeImport := call("GET", dingPath+"/deletion-impact", root, "", 200)
	if beforeImport["affectedMembers"] != float64(0) {
		t.Fatal("directory checks created an employee")
	}

	// A direct source grant never includes administrator previews or other sources.
	app := call("POST", base+"/oidc-applications", local, `{"displayName":"Directory worker","clientCredentials":true,"redirectUris":[]}`, 200)
	client := app["application"].(map[string]any)["clientId"].(string)
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(client+":"+app["clientSecret"].(string)))
	access := func(level string) {
		t.Helper()
		call("PUT", base+"/application-identities/"+client+"/directory-access/"+feiID, local, fmt.Sprintf(`{"access":%q}`, level), 200)
	}
	access("search")
	worker := f.applicationToken(auth, org, 200)
	call("GET", providers, worker, "", 403)
	call("GET", foreign+"/directory/sources", worker, "", 403)
	call("POST", base+"/dingtalk-directory/search", worker, search(dingID), 403)
	results := call("POST", base+"/feishu-directory/search", worker, search(feiID), 200)
	selected := results["items"].([]any)[0].(map[string]any)["selection"]
	pick := fmt.Sprintf(`{"providerId":%q,"selection":%q}`, feiID, selected)
	call("POST", base+"/feishu-directory/provision", worker, pick, 403)
	access("provision")
	call("GET", base+"/directory/sources", worker, "", 401)
	worker = f.applicationToken(auth, org, 200)
	for _, step := range []string{"preview", "batch-evidence"} {
		call("POST", base+"/feishu-directory/"+step, worker, pick, 403)
	}

	for _, source := range []struct {
		kind, id string
		index    int
	}{{"feishu", feiID, 0}, {"dingtalk", dingID, 1}} {
		directory := base + "/" + source.kind + "-directory/"
		call("GET", directory+"sources", local, "", 200)
		page := call("POST", directory+"search", local, search(source.id), 200)
		selection := page["items"].([]any)[source.index].(map[string]any)["selection"]
		body := fmt.Sprintf(`{"providerId":%q,"selection":%q}`, source.id, selection)
		call("POST", directory+"preview", local, body, 200)
		proof := call("POST", directory+"batch-evidence", local, body, 200)["evidence"]
		review := call("POST", directory+"batch-preview", local, fmt.Sprintf(`{"providerId":%q,"evidence":[%q]}`, source.id, proof), 200)
		row := review["items"].([]any)[0].(map[string]any)
		commit := fmt.Sprintf(`{"providerId":%q,"selection":%q,"confirmation":%q}`, source.id, selection, row["confirmation"])
		if source.kind == "feishu" {
			fei.jobNumber = "changed"
			if result := call("POST", directory+"batch-confirm", local, commit, 409); result["code"] != "review_changed" {
				t.Fatal("expected row review conflict")
			}
			fei.jobNumber = "00123"
		}
		created := call("POST", directory+"batch-confirm", local, commit, 200)
		token := local
		if source.kind == "feishu" {
			token = worker
		}
		reuse := call("POST", directory+"provision", token, body, 200)
		if created["created"] != true || reuse["created"] != false || reuse["memberId"] != created["memberId"] {
			t.Fatal("employee was not reused", source.kind)
		}
	}
	access("none")
	call("GET", base+"/directory/sources", worker, "", 401)

	preview := func() map[string]any {
		t.Helper()
		return call("GET", dingPath+"/deletion-impact", root, "", 200)
	}
	stale := fmt.Sprintf(`{"expectedRevision":%.0f,"affectedMembers":0,"losingLastSignIn":0}`, beforeImport["revision"])
	call("DELETE", dingPath, root, stale, 409, beforeImport["confirmation"].(string))
	impact := preview()
	deletion := fmt.Sprintf(`{"expectedRevision":%.0f,"affectedMembers":%.0f,"losingLastSignIn":%.0f}`, impact["revision"], impact["affectedMembers"], impact["losingLastSignIn"])
	if impact["affectedMembers"] != float64(1) {
		t.Fatal("missing bound employee")
	}
	// The roster size is unchanged, but losing an administrator changes the review.
	admin := base + "/members/" + f.member.ID + "/administrator"
	const revoke = `{"enabled":false}`
	roleReview := call("PUT", admin, root, revoke, 409)
	call("PUT", admin, root, revoke, 200, roleReview["impact"].(map[string]any)["confirmation"].(string))
	old := impact["confirmation"].(string)
	rejected := call("DELETE", dingPath, root, deletion, 409, old)
	if rejected["code"] != "administrator_impact_required" || rejected["impact"] == nil {
		t.Fatal("missing changed deletion impact")
	}
	current := preview()["confirmation"].(string)
	if old == current {
		t.Fatal("stale confirmation survived administrator change")
	}
	call("DELETE", dingPath, root, deletion, 200, current)
	call("DELETE", dingPath, root, deletion, 200, current)
	call("GET", dingPath+"/deletion-impact", root, "", 404)
	call("GET", feiPath+"/deletion-impact", root, "", 200)
	call("GET", base+"/dingtalk-application", root, "", 404)
	history := call("GET", "/api/v1/events?organizationId="+org, root, "", 200)
	for _, entry := range history["items"].([]any) {
		event := entry.(map[string]any)
		if event["action"] != "provider.delete" {
			continue
		}
		snapshot := event["snapshot"].(map[string]any)
		if snapshot["confirmedImpact"] == nil || snapshot["callingClientId"] != m.clientID || snapshot["requestId"] == nil {
			t.Fatal("missing confirmation or client attribution")
		}
		return
	}
	t.Fatal("missing provider deletion history")
}
