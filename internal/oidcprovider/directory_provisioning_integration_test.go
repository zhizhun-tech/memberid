//go:build integration

package oidcprovider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func (p *testDingTalk) SearchEmployees(_ context.Context, _, _, _, q string, _ int) ([]dingtalk.DirectoryEmployee, bool, error) {
	if p.searchBefore != nil {
		p.searchBefore()
	}
	if p.searchError != nil {
		return nil, false, p.searchError
	}
	if q != "Example" {
		return []dingtalk.DirectoryEmployee{}, false, nil
	}
	return []dingtalk.DirectoryEmployee{{UserID: "other-employee", UnionID: "other-union", Name: "Example Member", JobNumber: "101"}, {UserID: "example-employee", UnionID: "example-union", Name: "Example Member", JobNumber: "202"}}, false, nil
}

func TestDirectoryProvisioningAuthorizationRefresh(t *testing.T) {
	for _, tc := range []struct {
		step   string
		revoke bool
	}{
		{"search", false},
		{"selection", false},
		{"verification", false},
		{"selection", true},
		{"verification", true},
	} {
		t.Run(fmt.Sprintf("%s/revoke-%t", tc.step, tc.revoke), func(t *testing.T) {
			ctx := t.Context()
			f := newConfiguredFixture(t, true)
			org := f.member.OrganizationID
			checker, apps := enableDingTalk(t, f, true)
			if err := f.store.SetAdministrator(ctx, identity.OperatorPrincipal(), org, f.member.ID, true); err != nil {
				t.Fatal(err)
			}
			directory := new(testDingTalk)
			console := consoleProviderFixture(t, f, directory, new(testFeishu))
			consoleLogin(t, f, console, f.member.ID)
			csrf := consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
			base := "/api/organizations/" + org + "/dingtalk-directory/"
			refresh := func() {
				if _, err := apps.SynchronizeAuthorization(ctx, org); err != nil {
					t.Error(err)
				}
			}
			synchronize := func() {
				if tc.revoke {
					checker.authorizationError = dingtalk.ErrAuthorizationDenied
					refresh()
					checker.authorizationError = nil
				}
				refresh()
			}
			switch tc.step {
			case "search":
				directory.searchBefore = synchronize
			case "verification":
				directory.directoryBefore = synchronize
			}
			page := consoleJSON(t, f, console, "POST", base+"search", csrf, `{"query":"Example"}`, 200)
			pick := page["items"].([]any)[1].(map[string]any)["selection"]
			body, err := json.Marshal(map[string]any{"selection": pick})
			if err != nil {
				t.Fatal(err)
			}
			if tc.step == "selection" {
				synchronize()
			}
			want := http.StatusOK
			if tc.revoke {
				want = http.StatusConflict
			}
			result := consoleJSON(t, f, console, "POST", base+"provision", csrf, string(body), want)
			var bindings int
			if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM dingtalk_identities WHERE organization_id=resource_uuid($1,'org')", org).Scan(&bindings); err != nil {
				t.Fatal(err)
			}
			if want == http.StatusConflict {
				if bindings != 0 {
					t.Fatal("revoked selection created a binding")
				}
			} else if bindings != 1 || result["memberId"] != admittedMember(t, f, org) {
				t.Fatal("unchanged authorization must preserve the selected employee")
			}
		})
	}
}

func TestDirectoryProvisioningAndFirstSignIn(t *testing.T) {
	for _, race := range []bool{false, true} {
		t.Run(fmt.Sprintf("concurrent-login-%t", race), func(t *testing.T) {
			f := newConfiguredFixture(t, true)
			org := f.member.OrganizationID
			ctx := t.Context()
			provider, apps := configureDingTalk(t, f, true, race)
			if err := f.store.SetAdministrator(ctx, identity.OperatorPrincipal(), org, f.member.ID, true); err != nil {
				t.Fatal(err)
			}
			console := consoleFixture(t, f)
			consoleLogin(t, f, console, f.member.ID)
			csrf := consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
			base := "/api/organizations/" + org
			reg := consoleJSON(t, f, console, "POST", base+"/oidc-applications", csrf, `{"displayName":"Directory worker","clientCredentials":true,"redirectUris":[]}`, 200)
			client := reg["application"].(map[string]any)["clientId"].(string)
			assign := base + "/application-identities/" + client + "/directory-provisioning"
			grant := consoleJSON(t, f, console, "PUT", assign, csrf, `{"enabled":true}`, 200)
			if grant["assigned"] != false || grant["directoryProvisioning"] != true {
				t.Fatal("unexpected grants", grant)
			}
			form := url.Values{"grant_type": {"client_credentials"}, "memberid_organization": {org}, "scope": {identity.ManagementScope}, "resource": {f.server.URL + identity.ManagementResourcePath}}
			tok := f.call(browserClient(), "POST", "/oauth/token", form, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(client+":"+reg["clientSecret"].(string)))})
			f.status(tok, 200)
			api := httptest.NewServer(managementapi.BearerHandler(identity.NewManagementService(f.store, apps, nil, 0), f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
			defer api.Close()
			type response struct {
				code int
				data []byte
			}
			raw := jsonObject(t, tok)["access_token"].(string)
			call := func(path, body string) response {
				req, err := http.NewRequestWithContext(ctx, "POST", api.URL+path, strings.NewReader(body))
				if err != nil {
					panic(err)
				}
				req.Header.Set("Authorization", "Bearer "+raw)
				req.Header.Set("Content-Type", "application/json")
				res, err := api.Client().Do(req)
				if err != nil {
					return response{}
				}
				defer res.Body.Close()
				data, _ := io.ReadAll(res.Body)
				return response{res.StatusCode, data}
			}
			check := func(r response, want int) {
				t.Helper()
				if r.code != want {
					t.Fatalf("got %d %s, expected %d", r.code, r.data, want)
				}
			}
			sourceReq, err := http.NewRequestWithContext(ctx, "GET", api.URL+base+"/dingtalk-directory/sources", nil)
			if err != nil {
				t.Fatal(err)
			}
			sourceReq.Header.Set("Authorization", "Bearer "+raw)
			sourceResponse, err := api.Client().Do(sourceReq)
			if err != nil {
				t.Fatal(err)
			}
			var sources struct{ Items []identity.DirectorySource }
			err = json.NewDecoder(sourceResponse.Body).Decode(&sources)
			sourceResponse.Body.Close()
			if err != nil || sourceResponse.StatusCode != 200 || len(sources.Items) != 1 || sources.Items[0].ID == "" || sources.Items[0].ClientID != "example-client" {
				t.Fatal("directory-only source listing", sourceResponse.StatusCode, err)
			}
			search := base + "/dingtalk-directory/search"
			resolve := base + "/dingtalk-directory/provision"
			check(call(base+"/members", `{"displayName":"Not allowed"}`), 403)
			check(call("/api/organizations/"+f.otherMember.OrganizationID+"/dingtalk-directory/search", `{"query":"Example"}`), 403)
			check(call("/api/organizations/"+f.store.SystemOrganizationID()+"/dingtalk-directory/search", `{"query":"Example"}`), 403)
			r := call(search, `{"query":"Example"}`)
			check(r, 200)
			var page identity.DirectorySearch
			if err := json.Unmarshal(r.data, &page); err != nil || len(page.Items) != 2 || page.Items[0].DisplayName != page.Items[1].DisplayName || page.Items[1].JobNumber != "202" {
				t.Fatal("invalid search results", err)
			}
			selection := func(i int) string {
				b, _ := json.Marshal(map[string]string{"selection": page.Items[i].Selection})
				return string(b)
			}
			memberCount := func() (n int) {
				t.Helper()
				if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM members WHERE organization_id=resource_uuid($1,'org')", org).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return
			}
			beforeMembers := memberCount()
			check(call(resolve, selection(0)), 409) // Provider no longer confirms the selected pair.
			if memberCount() != beforeMembers {
				t.Fatal("a rejected selection created a Member")
			}
			count := func() (n int) {
				if err := f.store.Database().QueryRow(ctx, "SELECT (SELECT count(*) FROM authentication_sessions)+(SELECT count(*) FROM oidc_grants)").Scan(&n); err != nil {
					t.Fatal(err)
				}
				return
			}
			before := count()
			adminBrowser := f.browser
			f.browser = browserClient()
			_, verifier, callback := beginDingTalk(t, f, exampleClientID, "openid profile", org)
			start := make(chan struct{})
			done := make(chan response, 2)
			for range 2 {
				go func() { <-start; done <- call(resolve, selection(1)) }()
			}
			close(start)
			var login reply
			if race {
				login = f.call(f.browser, "GET", callback, nil, nil)
			}
			var id string
			created := 0
			type outcome struct {
				MemberID string `json:"memberId"`
				Created  *bool  `json:"created"`
			}
			for range 2 {
				r := <-done
				check(r, 200)
				var v outcome
				if json.Unmarshal(r.data, &v) != nil || v.Created == nil || !identity.ValidID(v.MemberID, identity.MemberKind) || id != "" && id != v.MemberID {
					t.Fatal("unstable provisioned Member")
				}
				id = v.MemberID
				if *v.Created {
					created++
				}
			}
			// A concurrent first sign-in can win creation before both confirmations.
			if created > 1 || !race && created != 1 {
				t.Fatalf("unexpected creation count %d", created)
			}
			if !race {
				if count() != before {
					t.Fatal("provisioning created a session or grant")
				}
				for _, tc := range []struct {
					stage  dingtalk.DirectoryOperation
					cause  error
					status int
					code   string
				}{
					{dingtalk.EmployeeSearch, dingtalk.ErrDirectoryPermission, 403, "directory_permission_denied"},
					{dingtalk.EmployeeDetail, dingtalk.ErrRateLimited, 429, "provider_rate_limited"},
					{dingtalk.EmployeeSearch, dingtalk.ErrUnavailable, 503, "provider_unavailable"},
				} {
					provider.searchError = &dingtalk.DirectoryError{Operation: tc.stage, Cause: tc.cause}
					failure := call(search, `{"query":"Example"}`)
					check(failure, tc.status)
					var problem map[string]string
					if json.Unmarshal(failure.data, &problem) != nil || len(problem) != 3 || problem["requestReference"] == "" || problem["error"] != tc.code || problem["operation"] != string(tc.stage) {
						t.Fatalf("unexpected directory error body: %s", failure.data)
					}
				}
				// An unavailable search capability must leave this binding usable at sign-in.
				provider.searchError = &dingtalk.DirectoryError{Operation: dingtalk.EmployeeSearch, Cause: dingtalk.ErrDirectoryPermission}
				login = f.call(f.browser, "GET", callback, nil, nil)
			}
			f.status(login, 303)
			pageReply := f.call(f.browser, "GET", login.header.Get("Location"), nil, nil)
			f.status(pageReply, 200)
			code := f.complete(pageReply, id)
			tokens := f.exchange(exampleClientID, code, verifier)
			f.status(tokens, 200)
			issued := jsonObject(t, tokens)
			if f.signedClaims(issued["id_token"].(string))["sub"] != id {
				t.Fatal("first sign-in changed Member")
			}
			info := f.userinfo(issued["access_token"].(string))
			f.status(info, 200)
			if jsonObject(t, info)["sub"] != id {
				t.Fatal("UserInfo did not return the provisioned Member")
			}
			again := call(resolve, selection(1))
			check(again, 200)
			var reused outcome
			if json.Unmarshal(again.data, &reused) != nil || reused.Created == nil || *reused.Created || reused.MemberID != id || memberCount() != beforeMembers+1 {
				t.Fatal("repeated provisioning and sign-in must resolve to one new Member")
			}
			if _, err := f.store.SetManualBlock(ctx, identity.OperatorPrincipal(), org, id, true); err != nil {
				t.Fatal(err)
			}
			check(call(resolve, selection(1)), 403)
			f.browser = adminBrowser
			consoleJSON(t, f, console, "PUT", assign, csrf, `{"enabled":false}`, 200)
			check(call(search, `{"query":"Example"}`), 401)
		})
	}
}

func TestDirectoryProvisioningCleanup(t *testing.T) {
	f := newConfiguredFixture(t, true)
	_, apps := enableDingTalk(t, f, true)
	ctx := t.Context()
	app, err := apps.Inspect(ctx, f.member.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	db := f.store.Database()
	if _, err := db.Exec(ctx, `INSERT INTO dingtalk_provisioning_guards(provider_id,external_member_id,expires_at)
 VALUES($1,'expired',now()-interval '1 minute'),($1,'current',now()+interval '5 minutes')`, app.ProviderID); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	var kept bool
	if err := db.QueryRow(ctx, "SELECT count(*)=1 AND min(external_member_id)='current' FROM dingtalk_provisioning_guards").Scan(&kept); err != nil || !kept {
		t.Fatal("incorrect guard cleanup", err)
	}
}
