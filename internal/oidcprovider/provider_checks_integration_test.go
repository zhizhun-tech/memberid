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

func TestConsoleProviderCredentialCheck(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, f.member.ID)
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	base := "/api/organizations/" + f.member.OrganizationID + "/providers"
	directory := consoleJSON(t, f, server, "GET", base, "", "", 200)
	if !strings.HasSuffix(directory["feishuLinkCallback"].(string), "/account/feishu/callback") || !strings.HasSuffix(directory["dingTalkLinkCallback"].(string), "/account/dingtalk/callback") {
		t.Fatal(directory)
	}
	app := consoleJSON(t, f, server, "POST", base+"/feishu", csrf, `{"displayName":"Example check","tenantId":"example-tenant","clientId":"cli_example","clientSecret":"synthetic-provider-secret","enabled":false}`, 200)
	path := base + "/feishu/" + app["id"].(string) + "/check"
	consoleJSON(t, f, server, "POST", path, "", "", 403)
	result := consoleJSON(t, f, server, "POST", path, csrf, "", 200)
	if result["status"] != "accepted" || result["revision"] != app["revision"] || len(result) != 3 {
		t.Fatal(result)
	}
	consoleJSON(t, f, server, "POST", "/api/organizations/"+f.otherMember.OrganizationID+"/providers/feishu/"+app["id"].(string)+"/check", csrf, "", 403)
}

type checkingDirectory struct {
	testDingTalk
	check func(string, string, string, string) (dingtalk.DirectoryCheck, error)
}

func (p *checkingDirectory) CheckDirectory(_ context.Context, corp, app, secret, query string) (dingtalk.DirectoryCheck, error) {
	return p.check(corp, app, secret, query)
}

func TestConsoleDingTalkDirectoryCheck(t *testing.T) {
	f := newFixture(t)
	org := f.member.OrganizationID
	setAdmin := func(enabled bool) {
		if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), org, f.member.ID, enabled); err != nil {
			t.Error(err)
		}
	}
	setAdmin(true)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	backup, err := f.store.CreateMember(ctx, operator, org, "", "Backup administrator")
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
	server := consoleProviderFixture(t, f, provider, new(testFeishu))
	consoleLogin(t, f, server, f.member.ID)
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	base := "/api/organizations/" + org
	create := func(id string) string {
		app := consoleJSON(t, f, server, "POST", base+"/providers/dingtalk", csrf,
			`{"displayName":"`+id+`","tenantId":"example-corp","clientId":"`+id+`","clientSecret":"synthetic-`+id+`","enabled":true}`, 200)
		return app["id"].(string)
	}
	first, second := create("first-client"), create("second-client")
	path := func(id string) string { return base + "/providers/dingtalk/" + id + "/directory-check" }
	const input = `{"query":"Example"}`
	consoleJSON(t, f, server, "POST", path(first), "", input, 403)
	consoleJSON(t, f, server, "POST", path(first), csrf, `{"query":" "}`, 400)
	consoleJSON(t, f, server, "POST", strings.Replace(path(first), org, f.otherMember.OrganizationID, 1), csrf, input, 403)
	consoleJSON(t, f, server, "POST", path("unknown"), csrf, input, 400)
	consoleJSON(t, f, server, "POST", path("018e9d2c-5431-77b0-8787-672da18bc650"), csrf, input, 404)

	verified := dingtalk.Observation{Status: "verified", CheckedAt: time.Now().UTC()}
	denied := dingtalk.Observation{Status: "denied", CheckedAt: time.Now().UTC()}
	unchecked := dingtalk.Observation{Status: "unchecked"}
	provider.check = func(corp, app, secret, query string) (dingtalk.DirectoryCheck, error) {
		if corp != "example-corp" || secret != "synthetic-"+app || query != "Example" {
			t.Error("incorrect source or query")
		}
		if app == "second-client" {
			return dingtalk.DirectoryCheck{ApplicationToken: verified, EmployeeSearch: verified, EmployeeDetail: denied, Match: "single"},
				&dingtalk.DirectoryError{Operation: dingtalk.EmployeeDetail, Cause: dingtalk.ErrDirectoryPermission}
		}
		return dingtalk.DirectoryCheck{ApplicationToken: denied, EmployeeSearch: unchecked, EmployeeDetail: unchecked},
			&dingtalk.DirectoryError{Operation: dingtalk.ApplicationToken, Cause: dingtalk.ErrAuthorizationDenied}
	}
	check := func(id string) map[string]any {
		report := consoleJSON(t, f, server, "POST", path(id), csrf, input, 200)
		if ref, ok := report["requestReference"].(string); !ok || ref == "" {
			t.Fatal("missing request reference")
		}
		if report["sourceId"] != id || report["revision"] != float64(1) || report["applicationToken"].(map[string]any)["checkedAt"] == nil {
			t.Fatal(report)
		}
		return report
	}
	partial := check(second)
	if partial["employeeDetail"].(map[string]any)["status"] != "denied" || partial["match"] != "single" {
		t.Fatal(partial)
	}
	revoked := check(first)
	if revoked["applicationToken"].(map[string]any)["status"] != "denied" || revoked["employeeSearch"].(map[string]any)["checkedAt"] != nil {
		t.Fatal(revoked)
	}
	items := consoleJSON(t, f, server, "GET", base+"/dingtalk-directory/sources", "", "", 200)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != second {
		t.Fatal("only definitive application denial should revoke its source")
	}
	consoleJSON(t, f, server, "POST", path(first), csrf, input, 403)
	provider.check = func(_, _, _, _ string) (dingtalk.DirectoryCheck, error) {
		setAdmin(false)
		return dingtalk.DirectoryCheck{}, nil
	}
	consoleJSON(t, f, server, "POST", path(second), csrf, input, 401)
}
