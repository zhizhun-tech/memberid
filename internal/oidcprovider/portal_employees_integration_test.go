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
