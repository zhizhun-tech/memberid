//go:build integration

package oidcprovider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func (p *testFeishu) SearchEmployees(_ context.Context, _, _, q, page string) ([]feishu.Employee, string, error) {
	if p.searchError != nil {
		return nil, "", p.searchError
	}
	if page != "" {
		return []feishu.Employee{{OpenID: "ou_contact", Name: "Contact only"}}, "", nil
	}
	return []feishu.Employee{{OpenID: "ou_example", Name: "Example", Names: []string{"小明"}, JobNumber: "00123", Title: "Engineer", Department: "Development"}, {OpenID: "ou_other", Name: "Example"}}, "more", nil
}
func (p *testFeishu) Employee(_ context.Context, _, _, id string, field *directory.Username) (feishu.Employee, error) {
	if p.directoryBefore != nil {
		p.directoryBefore()
	}
	e := p.directoryEmployee
	if e.OpenID == "" {
		e.OpenID = id
	}
	e.Name = "Example"
	if field != nil && field.Source == "jobNumber" {
		field.Value = p.jobNumber
	}
	return e, p.directoryError
}

func TestFeishuDirectoryPending(t *testing.T) {
	for _, state := range []string{"acceptance", "activation", "withdrawn"} {
		t.Run(state, func(t *testing.T) {
			f, _, provider, _, server, csrf := externalProviderFixture(t)
			org := f.member.OrganizationID
			base := "/api/organizations/" + org
			call := func(path, input string, status int) map[string]any {
				return consoleJSON(t, f, server, "POST", base+path, csrf, input, status)
			}
			id := call("/providers/feishu", `{"displayName":"Demo","tenantId":"example-tenant","clientId":"cli_first","clientSecret":"`+config.RandomSecret()+`","enabled":true,"autoCreateMembers":false,"usernameSource":"jobNumber"}`, 200)["id"].(string)
			root := "/feishu-directory/"
			check := "/providers/feishu/" + id + "/directory-check"
			sample := func(query string) map[string]any { return call(check, fmt.Sprintf(`{"query":%q}`, query), 200) }
			if sample("Nobody")["sample"] != "empty" || sample("Example")["sample"] != "ambiguous" {
				t.Fatal("diagnostic sample")
			}
			provider.searchError = &feishu.DirectoryError{Operation: "employeeSearch", Cause: feishu.ErrPermissionDenied}
			if sample("小明")["search"] != "denied" {
				t.Fatal("denial hidden")
			}
			provider.searchError = nil
			provider.directoryError = &feishu.DirectoryError{Operation: "identityStatus", Cause: feishu.ErrMembershipUnknown}
			if sample("小明")["identityStatus"] != "inconclusive" {
				t.Fatal("missing status")
			}
			provider.directoryError = nil
			diag := sample("小明")
			raw, _ := json.Marshal(diag)
			if diag["identityStatus"] != "verified" || strings.Contains(string(raw), "ou_example") || strings.Contains(string(raw), "selection") {
				t.Fatal("diagnostic leakage")
			}
			call(root+"search", `{"providerId":"`+id+`","query":"  "}`, 400)
			search := call(root+"search", `{"providerId":"`+id+`","query":"小明"}`, 200)
			rows := search["items"].([]any)
			if len(rows) != 1 || search["nextOffset"] != nil || len(rows[0].(map[string]any)) != 6 {
				t.Fatal("unexpected candidate fields")
			}
			selection := rows[0].(map[string]any)["selection"].(string)
			body := fmt.Sprintf(`{"providerId":%q,"selection":%q}`, id, selection)
			provider.directoryEmployee.Frozen = true
			call(root+"provision", body, 403)
			provider.directoryEmployee = feishu.Employee{Waiting: state}
			if state == "withdrawn" {
				provider.directoryEmployee.Waiting = "acceptance"
			}
			preview := call(root+"preview", body, 200)
			if preview["waiting"] != provider.directoryEmployee.Waiting || preview["usernameIssue"] != "missing" {
				t.Fatal(preview)
			}
			evidence := call(root+"batch-evidence", body, 200)["evidence"].(string)
			batch := call(root+"batch-preview", fmt.Sprintf(`{"providerId":%q,"evidence":[%q,%q]}`, id, evidence, evidence), 200)
			review := batch["items"].([]any)
			if len(review) != 1 || review[0].(map[string]any)["waiting"] != provider.directoryEmployee.Waiting {
				t.Fatal("batch waiting")
			}
			confirm := fmt.Sprintf(`{"providerId":%q,"selection":%q,"confirmation":%q}`, id, selection, review[0].(map[string]any)["confirmation"])
			provider.directoryError = &feishu.DirectoryError{Operation: "employeeDetail", Cause: feishu.ErrRateLimited}
			call(root+"batch-confirm", confirm, 429)
			provider.directoryError = nil
			result := call(root+"batch-confirm", confirm, 200)
			if changed := call(root+"batch-confirm", confirm, 409); changed["error"] != "review_changed" {
				t.Fatal("stale review", changed)
			}
			member := result["memberId"].(string)
			if result["created"] != true || call(root+"provision", body, 200)["created"] != false {
				t.Fatal("not idempotent")
			}
			before := provider.membershipCalls.Load()
			diagnosis := checkApplication(t, f, server, org, member, exampleClientID, "blocked")
			if len(diagnosis.Methods) != 1 || !diagnosis.Methods[0].Authority || diagnosis.Methods[0].ConfirmedAt != nil || diagnosis.Methods[0].Reasons[0] != provider.directoryEmployee.Waiting || before != provider.membershipCalls.Load() {
				t.Fatal(diagnosis)
			}
			db := f.store.Database()
			ctx := t.Context()
			var verified bool
			if err := db.QueryRow(ctx, `SELECT employment_confirmed_at IS NOT NULL FROM member_auth_factor_bindings WHERE member_id=$1`, member).Scan(&verified); err != nil || verified {
				t.Fatal("pending employment", err)
			}
			var group string
			if err := db.QueryRow(ctx, `INSERT INTO member_groups(id,organization_id,display_name,revision) VALUES(gen_random_uuid(),$1,'Test',1) RETURNING id::text`, org).Scan(&group); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(ctx, `INSERT INTO member_group_memberships(organization_id,group_id,member_id) VALUES($1,$2,$3)`, org, group, member); err != nil {
				t.Fatal(err)
			}
			provider.directoryError = feishu.ErrMembershipUnknown
			if _, err := f.service.feishu.ReconcileMemberships(ctx); !errors.Is(err, identity.ErrFeishuReconciliationIncomplete) {
				t.Fatal(err)
			}
			provider.directoryError = nil
			if state == "withdrawn" {
				provider.directoryEmployee.Cancelled = true
				for range 2 {
					if _, err := f.service.feishu.ReconcileMemberships(ctx); err != nil {
						t.Fatal(err)
					}
				}
				provider.directoryEmployee.Cancelled = false
				if _, err := f.service.feishu.ReconcileMemberships(ctx); err != nil {
					t.Fatal(err)
				}
				var protected bool
				if err := db.QueryRow(ctx, `SELECT external_departure AND EXISTS(SELECT FROM departed_group_memberships WHERE member_id=$1) AND NOT EXISTS(SELECT FROM member_group_memberships WHERE member_id=$1) FROM members WHERE id=$1`, member).Scan(&protected); err != nil || !protected {
					t.Fatal("lost withdrawal snapshot", err)
				}
				return
			}
			provider.directoryEmployee.Waiting = "activation"
			if _, err := f.service.feishu.ReconcileMemberships(ctx); err != nil {
				t.Fatal(err)
			}
			provider.directoryEmployee.Waiting = ""
			provider.jobNumber = "late-job"
			callback, verifier := feishuLoginCallback(t, f, id)
			response := f.call(f.browser, "GET", callback, nil, nil)
			f.status(response, 303)
			page := f.call(f.browser, "GET", response.header.Get("Location"), nil, nil)
			token := f.exchange(exampleClientID, f.complete(page, member), verifier)
			f.status(token, 200)
			if f.signedClaims(jsonObject(t, token)["id_token"].(string))["sub"] != member {
				t.Fatal("unexpected subject")
			}
			var preserved bool
			if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT FROM member_group_memberships WHERE member_id=$1) AND NOT EXISTS(SELECT FROM member_auth_factor_bindings WHERE member_id=$1 AND factor_type='password')`, member).Scan(&preserved); err != nil || !preserved {
				t.Fatal("changed pending assignments", err)
			}
		})
	}
}

func TestFeishuDirectoryApplication(t *testing.T) {
	f, _, provider, ding, server, csrf := externalProviderFixture(t)
	org := f.member.OrganizationID
	base := "/api/organizations/" + org
	post := func(path, body string) map[string]any {
		return consoleJSON(t, f, server, "POST", base+path, csrf, body, 200)
	}
	source := func(client string) string {
		return post("/providers/feishu", `{"displayName":"Example","tenantId":"example-tenant","clientId":"`+client+`","clientSecret":"`+config.RandomSecret()+`","enabled":true}`)["id"].(string)
	}
	first, second := source("cli_first"), source("cli_second")
	reg := post("/oidc-applications", `{"displayName":"Worker","clientCredentials":true,"redirectUris":[]}`)
	client := reg["application"].(map[string]any)["clientId"].(string)
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(client+":"+reg["clientSecret"].(string)))
	grant := base + "/application-identities/" + client
	access := func(id, level string) {
		consoleJSON(t, f, server, "PUT", grant+"/directory-access/"+id, csrf, `{"access":"`+level+`"}`, 200)
	}
	access(first, "provision")
	access(second, "search")
	api := httptest.NewServer(managementapi.BearerHandler(identity.NewManagementService(f.store, ding, f.service.feishu, 0), f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
	defer api.Close()
	call := func(method, path, body string, status int) map[string]any {
		t.Helper()
		token := f.applicationToken(auth, org, 200)
		req, err := http.NewRequestWithContext(t.Context(), method, api.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		if err = json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode != status {
			t.Fatalf("%s expected %d, got %d %v %v", path, status, res.StatusCode, err, out)
		}
		return out
	}
	list := func() int { return len(call("GET", base+"/directory/sources", "", 200)["items"].([]any)) }
	third := source("cli_third")
	if list() != 2 {
		t.Fatal("new source inherited grant")
	}
	call("GET", "/api/organizations/"+f.otherMember.OrganizationID+"/directory/sources", "", 403)
	root := base + "/feishu-directory/"
	selectOne := func(id string) string {
		item := call("POST", root+"search", `{"providerId":"`+id+`","query":"00123"}`, 200)["items"].([]any)[0].(map[string]any)
		if len(item) != 6 {
			t.Fatal("field set", len(item))
		}
		return `{"providerId":"` + id + `","selection":"` + item["selection"].(string) + `"}`
	}
	call("GET", base+"/members/"+f.member.ID+"/sign-in-checks", "", 403)
	body := selectOne(first)
	call("POST", root+"provision", selectOne(second), 403)
	call("POST", root+"batch-evidence", selectOne(second), 403)
	call("POST", root+"batch-evidence", body, 403)
	call("POST", root+"preview", body, 403)
	call("PUT", grant+"/directory-access/"+third, `{"access":"provision"}`, 403)
	provider.directoryBefore = func() { access(first, "search") }
	call("POST", root+"provision", body, 401)
	provider.directoryBefore = nil
	call("POST", root+"provision", body, 403)
	access(first, "none")
	if list() != 1 {
		t.Fatal("revoked source still listed")
	}
	consoleJSON(t, f, server, "PUT", grant+"/administrator", csrf, `{"enabled":true}`, 200)
	if list() != 3 {
		t.Fatal("administrator scope")
	}
	call("PUT", grant+"/directory-access/"+first, `{"access":"provision"}`, 200)
	call("POST", root+"provision", strings.Replace(body, first, second, 1), 409)
	consoleJSON(t, f, server, "PUT", grant+"/administrator", csrf, `{"enabled":false}`, 200)
	if list() != 2 {
		t.Fatal("residual role")
	}
	result := call("POST", root+"provision", body, 200)
	retry := call("POST", root+"provision", selectOne(first), 200)
	if result["created"] != true || retry["created"] != false || result["memberId"] != retry["memberId"] {
		t.Fatal("duplicate or unauthorized creation")
	}
}

func TestFeishuDirectoryLinkOrder(t *testing.T) {
	for _, first := range []string{"link", "provision", "concurrent"} {
		t.Run(first, func(t *testing.T) {
			f, _, id, page := feishuAccountFixture(t)
			ctx := t.Context()
			var grant string
			if err := f.store.Database().QueryRow(ctx, "SELECT id::text FROM oidc_grants WHERE data->>'memberId'=$1", f.member.ID).Scan(&grant); err != nil {
				t.Fatal(err)
			}
			org := f.member.OrganizationID
			svc := identity.NewManagementService(f.store, nil, f.service.feishu, 0)
			actor := identity.ManagementPrincipal(f.member.ID, grant)
			pick := func() string {
				found, err := svc.SearchFeishuEmployees(ctx, actor, org, id, "小明", 0)
				if err != nil || len(found.Items) != 1 {
					t.Fatal(err)
				}
				return found.Items[0].Selection
			}
			callback := startFeishuAccount(f, page, id)
			a, b := pick(), pick()
			type outcome struct {
				result identity.DirectoryProvisioningResult
				err    error
			}
			done := make(chan outcome, 2)
			add := func(token string) {
				result, err := svc.ProvisionFeishuEmployee(ctx, actor, org, id, token)
				done <- outcome{result, err}
			}
			link := func() bool {
				response := f.call(f.browser, "GET", callback, nil, nil)
				f.status(response, 200)
				if strings.Contains(response.body, "Feishu is linked") {
					return true
				}
				if !strings.Contains(response.body, "binding conflict exists") {
					t.Fatal("missing conflict")
				}
				return false
			}
			linked := false
			if first == "link" {
				linked = link()
			}
			go add(a)
			go add(b)
			if first == "concurrent" {
				linked = link()
			}
			x, y := <-done, <-done
			if first == "provision" {
				linked = link()
			}
			if x.err != nil || y.err != nil || x.result.MemberID != y.result.MemberID || x.result.Created && y.result.Created || linked != (x.result.MemberID == f.member.ID) || linked == (x.result.Created || y.result.Created) {
				t.Fatal(first, linked, x, y)
			}
			if first == "link" && !linked || first == "provision" && linked {
				t.Fatal("binding transferred")
			}
			var events int
			if err := f.store.Database().QueryRow(ctx, `SELECT count(*) FROM management_events WHERE action='member.directoryProvision' AND member_uuid=$1`, x.result.MemberID).Scan(&events); err != nil || linked && events != 0 || !linked && events != 1 {
				t.Fatal("creation event", events, err)
			}
		})
	}
}
