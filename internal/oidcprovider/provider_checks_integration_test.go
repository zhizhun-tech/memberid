//go:build integration

package oidcprovider

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestManagementProviderCredentialCheck(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + f.member.OrganizationID + "/providers"
	directory := server.request("GET", base, "", 200)
	if !strings.HasSuffix(directory["feishuLinkCallback"].(string), "/account/feishu/callback") || !strings.HasSuffix(directory["dingTalkLinkCallback"].(string), "/account/dingtalk/callback") {
		t.Fatal(directory)
	}
	app := server.request("POST", base+"/feishu", `{"displayName":"Example check","tenantId":"example-tenant","clientId":"cli_example","clientSecret":"synthetic-provider-secret","enabled":false}`, 200)
	path := base + "/feishu/" + app["id"].(string) + "/check"
	server.call("POST", path, "invalid", "", 401)
	result := server.request("POST", path, "", 200)
	if result["status"] != "accepted" || result["revision"] != app["revision"] || len(result) != 3 {
		t.Fatal(result)
	}
	server.request("POST", "/api/v1/organizations/"+f.otherMember.OrganizationID+"/providers/feishu/"+app["id"].(string)+"/check", "", 403)
}

type checkingDirectory struct {
	testDingTalk
	check func(string, string, string, string) (dingtalk.DirectoryCheck, error)
}

func (p *checkingDirectory) CheckDirectory(_ context.Context, corp, app, secret, query string) (dingtalk.DirectoryCheck, error) {
	return p.check(corp, app, secret, query)
}

func TestManagementDingTalkDirectoryCheck(t *testing.T) {
	f := newFixture(t)
	org := f.member.OrganizationID
	setAdmin := func(enabled bool) {
		if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), org, f.member.ID, enabled); err != nil {
			t.Error(err)
		}
	}
	setAdmin(true)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	backup, err := f.store.CreateMember(ctx, operator, org, "Backup administrator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.SetMemberPassword(ctx, operator, org, backup.ID, "backup"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, operator, org, backup.ID, true); err != nil {
		t.Fatal(err)
	}
	provider := new(checkingDirectory)
	server := managementFixture(t, f, f.store, provider, new(testFeishu))
	server.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + org
	create := func(id string) string {
		app := server.request("POST", base+"/providers/dingtalk",
			`{"displayName":"`+id+`","tenantId":"example-corp","clientId":"`+id+`","clientSecret":"synthetic-`+id+`","enabled":true}`, 200)
		return app["id"].(string)
	}
	first, second := create("first-client"), create("second-client")
	path := func(id string) string { return base + "/providers/dingtalk/" + id + "/directory-check" }
	const input = `{"query":"Example"}`
	server.call("POST", path(first), "invalid", input, 401)
	server.request("POST", path(first), `{"query":" "}`, 400)
	server.request("POST", strings.Replace(path(first), org, f.otherMember.OrganizationID, 1), input, 403)
	server.request("POST", path("unknown"), input, 400)
	server.request("POST", path("018e9d2c-5431-47b0-8787-672da18bc650"), input, 404)

	verified := dingtalk.Observation{Status: "verified", CheckedAt: time.Now().UTC()}
	denied := dingtalk.Observation{Status: "denied", CheckedAt: time.Now().UTC()}
	unchecked := dingtalk.Observation{Status: "unchecked"}
	provider.check = func(corp, app, secret, query string) (dingtalk.DirectoryCheck, error) {
		if corp != "example-corp" || secret != "synthetic-"+app || query != "Example" {
			t.Error("incorrect source or query")
		}
		if app == "second-client" {
			return dingtalk.DirectoryCheck{ApplicationToken: verified, EmployeeSearch: verified, EmployeeDetail: denied, DepartureRecords: verified, Match: "single"},
				&dingtalk.DirectoryError{Operation: dingtalk.EmployeeDetail, Cause: dingtalk.ErrDirectoryPermission}
		}
		return dingtalk.DirectoryCheck{ApplicationToken: denied, EmployeeSearch: unchecked, EmployeeDetail: unchecked, DepartureRecords: unchecked},
			&dingtalk.DirectoryError{Operation: dingtalk.ApplicationToken, Cause: dingtalk.ErrAuthorizationDenied}
	}
	check := func(id string) map[string]any {
		report := server.request("POST", path(id), input, 200)
		if ref, ok := report["requestReference"].(string); !ok || ref == "" {
			t.Fatal("missing request reference")
		}
		if report["sourceId"] != id || report["revision"] != float64(1) || report["applicationToken"].(map[string]any)["checkedAt"] == nil {
			t.Fatal(report)
		}
		return report
	}
	partial := check(second)
	if partial["employeeDetail"].(map[string]any)["status"] != "denied" || partial["departureRecords"].(map[string]any)["status"] != "verified" || partial["match"] != "single" {
		t.Fatal(partial)
	}
	revoked := check(first)
	if revoked["applicationToken"].(map[string]any)["status"] != "denied" || revoked["departureRecords"].(map[string]any)["status"] != "unchecked" || revoked["employeeSearch"].(map[string]any)["checkedAt"] != nil {
		t.Fatal(revoked)
	}
	items := server.request("GET", base+"/dingtalk-directory/sources", "", 200)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != second {
		t.Fatal("only definitive application denial should revoke its source")
	}
	server.request("POST", path(first), input, 403)
	provider.check = func(_, _, _, _ string) (dingtalk.DirectoryCheck, error) {
		setAdmin(false)
		return dingtalk.DirectoryCheck{}, nil
	}
	server.request("POST", path(second), input, 403)
}
