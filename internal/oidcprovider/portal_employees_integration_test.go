//go:build integration

package oidcprovider

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

// Exercise the browser equivalents of the independent requests in TestProvidersV1.
func TestPortalEmployees(t *testing.T) {
	ding := new(checkingDirectory)
	fei := &testFeishu{jobNumber: "00123"}
	runPortalWithProviders(t, ding, fei, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		org := "organizations/" + f.member.OrganizationID
		foreign := "organizations/" + f.otherMember.OrganizationID
		call("GET", foreign+"/directory/sources", "", 403)
		list := func() int { return len(call("GET", org+"/directory/sources", "", 200)["items"].([]any)) }
		if list() != 0 {
			t.Fatal("unexpected initial sources")
		}
		credentials := fmt.Sprintf(`{"corpId":"example-corp","clientId":"example-client","clientSecret":%q,"expectedRevision":0}`, config.RandomSecret())
		dingID := call("PUT", org+"/dingtalk-application", credentials, 200)["providerId"].(string)
		create := fmt.Sprintf(`{"displayName":"Feishu","tenantId":"example-tenant","clientId":"cli_first","clientSecret":%q,"enabled":true,"usernameSource":"jobNumber"}`, config.RandomSecret())
		feiID := call("POST", org+"/providers/feishu", create, 200)["id"].(string)
		if list() != 2 {
			t.Fatal("missing sources")
		}

		search := func(id string) string { return fmt.Sprintf(`{"providerId":%q,"query":"Example","offset":0}`, id) }
		call("POST", foreign+"/feishu-directory/search", search(feiID), 403)
		call("POST", org+"/feishu-directory/search", fmt.Sprintf(`{"providerId":%q,"query":"Example","selection":"extra"}`, feiID), 400)
		ding.searchError = &dingtalk.DirectoryError{Operation: dingtalk.EmployeeSearch, Cause: dingtalk.ErrRateLimited}
		fault := call("POST", org+"/dingtalk-directory/search", search(dingID), 429)
		if fault["code"] != "provider_rate_limited" || fault["operation"] != "employeeSearch" || fault["requestReference"] == nil {
			t.Fatal("missing provider diagnostics")
		}
		ding.searchError = nil
		fei.searchError = &feishu.DirectoryError{Operation: "search", Cause: feishu.ErrPermissionDenied}
		fault = call("POST", org+"/feishu-directory/search", search(feiID), 403)
		if fault["code"] != "directory_permission_denied" || fault["operation"] != "search" {
			t.Fatal("missing directory permission failure")
		}
		fei.searchError = &feishu.DirectoryError{Operation: "search", Cause: errors.New("private upstream error")}
		fault = call("POST", org+"/feishu-directory/search", search(feiID), 503)
		if fault["code"] != "provider_unavailable" || strings.Contains(fmt.Sprint(fault), "private upstream error") {
			t.Fatal("incorrect upstream error projection")
		}
		fei.searchError = nil

		for _, source := range []struct {
			kind, id string
			index    int
		}{{"feishu", feiID, 0}, {"dingtalk", dingID, 1}} {
			directory := org + "/" + source.kind + "-directory/"
			sources := call("GET", directory+"sources", "", 200)["items"].([]any)
			if len(sources) != 1 || sources[0].(map[string]any)["id"] != source.id {
				t.Fatal("source filter mismatch", source.kind)
			}
			page := call("POST", directory+"search", search(source.id), 200)
			selection := page["items"].([]any)[source.index].(map[string]any)["selection"]
			body := fmt.Sprintf(`{"providerId":%q,"selection":%q}`, source.id, selection)
			call("POST", directory+"preview", body, 200)
			review := func() string {
				t.Helper()
				proof := call("POST", directory+"batch-evidence", body, 200)["evidence"]
				plan := call("POST", directory+"batch-preview", fmt.Sprintf(`{"providerId":%q,"evidence":[%q]}`, source.id, proof), 200)
				row := plan["items"].([]any)[0].(map[string]any)
				if row["reuse"] == true || row["confirmation"] == nil {
					t.Fatal("preview created a binding or lacks a confirmation")
				}
				return fmt.Sprintf(`{"providerId":%q,"selection":%q,"confirmation":%q}`, source.id, selection, row["confirmation"])
			}
			commit := review()
			if source.kind == "feishu" {
				fei.jobNumber = "changed"
				if result := call("POST", directory+"batch-confirm", commit, 409); result["code"] != "review_changed" {
					t.Fatal("expected row review conflict")
				}
				commit = review()
			}
			created := call("POST", directory+"batch-confirm", commit, 200)
			reuse := call("POST", directory+"provision", body, 200)
			if created["created"] != true || reuse["created"] != false || reuse["memberId"] != created["memberId"] {
				t.Fatal("incorrect provisioning or reuse", source.kind)
			}
		}
	})
}

// Search and bind through the public HTTP stack. Neither employee completes a login.
func TestPortalDirectoryBindings(t *testing.T) {
	ding, fei := new(checkingDirectory), new(testFeishu)
	runPortalWithProviders(t, ding, fei, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		org := "organizations/" + f.member.OrganizationID
		credentials := fmt.Sprintf(`{"corpId":"example-corp","clientId":"example-client","clientSecret":%q,"expectedRevision":0}`, config.RandomSecret())
		dingID := call("PUT", org+"/dingtalk-application", credentials, 200)["providerId"].(string)
		create := fmt.Sprintf(`{"displayName":"Feishu","tenantId":"example-tenant","clientId":"cli_first","clientSecret":%q,"enabled":true}`, config.RandomSecret())
		feiID := call("POST", org+"/providers/feishu", create, 200)["id"].(string)
		own := org + "/members/" + f.member.ID
		foreign := "organizations/" + f.otherMember.OrganizationID + "/members/" + f.otherMember.ID
		for _, source := range []struct {
			kind, id string
			index    int
		}{{"feishu", feiID, 0}, {"dingtalk", dingID, 1}} {
			selectEmployee := func() string {
				t.Helper()
				page := call("POST", org+"/"+source.kind+"-directory/search", fmt.Sprintf(`{"providerId":%q,"query":"Example","offset":0}`, source.id), 200)
				selection := page["items"].([]any)[source.index].(map[string]any)["selection"]
				return fmt.Sprintf(`{"providerType":%q,"providerId":%q,"selection":%q}`, source.kind, source.id, selection)
			}
			const bind = "/directory-bindings"
			input := selectEmployee()
			call("POST", foreign+bind, input, 403)
			if source.kind == "feishu" {
				fei.directoryError = &feishu.DirectoryError{Operation: "employee", Cause: feishu.ErrRateLimited}
				call("POST", own+bind, input, 429)
				fei.directoryError = nil
				fei.directoryEmployee.Waiting = "activation"
				call("POST", own+bind, input, 403)
				fei.directoryEmployee.Waiting = ""
			} else {
				ding.directoryError = &dingtalk.DirectoryError{Operation: dingtalk.EmployeeSearch, Cause: dingtalk.ErrRateLimited}
				call("POST", own+bind, input, 429)
				ding.directoryError = dingtalk.ErrNotMember
				call("POST", own+bind, input, 409)
				ding.directoryError = nil
			}
			first := call("POST", own+bind, input, 200)
			if first["memberId"] != f.member.ID || first["factorType"] != source.kind {
				t.Fatal("wrong owner", first)
			}
			revoke := own + "/bindings/" + first["authenticationFactorId"].(string)
			id := call("POST", org+"/members", `{"displayName":"Former"}`, 200)["id"].(string)
			peer := org + "/members/" + id
			call("POST", peer+bind, input, 409)
			call("DELETE", revoke, "", 200)
			call("POST", own+bind, input, 409)
			again := call("POST", own+bind, selectEmployee(), 200)
			if again["id"] == first["id"] || again["authenticationFactorId"] == first["authenticationFactorId"] {
				t.Fatal("reused a retired identity")
			}
			call("DELETE", revoke, "", 200)
			call("POST", peer+bind, selectEmployee(), 409)
			call("DELETE", own+"/bindings/"+again["authenticationFactorId"].(string), "", 200)
			if _, err := f.store.Database().Exec(t.Context(), "UPDATE members SET external_departure=true,manual_block=true WHERE id=$1", id); err != nil {
				t.Fatal(err)
			}
			b := call("POST", peer+bind, selectEmployee(), 200)
			authority := b["id"].(string)
			setAuthority := func(value string) {
				t.Helper()
				change := fmt.Sprintf(`{"action":"assign","authority":%q`, value)
				preview := call("POST", peer+"/lifecycle/preview", change+"}", 200)
				call("PUT", peer+"/lifecycle", change+fmt.Sprintf(`,"confirmation":%q}`, preview["confirmation"]), 200)
				if state := call("GET", peer+"/lifecycle", "", 200); state["authority"] != value || state["departed"] != true || state["manualBlock"] != true {
					t.Fatal("switch lifted a restriction", state)
				}
			}
			setAuthority(authority)
			revoke = peer + "/bindings/" + b["authenticationFactorId"].(string)
			call("DELETE", revoke, "", 409)
			setAuthority("local")
			call("DELETE", revoke, "", 200)
			history := call("GET", peer+"/bindings", "", 200)["items"].([]any)
			if len(history) != 1 || history[0].(map[string]any)["status"] != "revoked" {
				t.Fatal("missing history", history)
			}
			newID := call("POST", org+"/members", `{"displayName":"New"}`, 200)["id"].(string)
			if next := call("POST", org+"/members/"+newID+bind, selectEmployee(), 200); next["memberId"] != newID || next["id"] == authority {
				t.Fatal("wrong replacement", next)
			}
		}
	})
}
