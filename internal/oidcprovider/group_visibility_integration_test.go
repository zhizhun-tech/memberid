//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestUserInfoGroups(t *testing.T) {
	f := newConfiguredFixture(t, true)
	f.updateClient(secondClientID, func(c *config.Client) { c.ClientCredentials = true })
	ctx, op, m := t.Context(), identity.OperatorPrincipal(), f.otherMember
	f.shareExampleApplication(true)
	if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, m.ID)
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	base := "/api/organizations/" + m.OrganizationID
	call := func(method, path, body string, status int) map[string]any {
		t.Helper()
		return consoleJSON(t, f, server, method, path, csrf, body, status)
	}
	visible := func(client string) string { return base + "/oidc-applications/" + client + "/group-visibility" }
	path := visible(exampleClientID)
	call("GET", "/api/organizations/"+f.member.OrganizationID+"/oidc-applications/"+exampleClientID+"/group-visibility", "", 403)
	call("GET", visible(registrationClientID), "", 404)
	initial := call("GET", path, "", 200)
	if len(initial["groups"].([]any)) != 0 || initial["revision"] != float64(1) {
		t.Fatal(initial)
	}
	save := func(client string, ids []string, status int) string {
		t.Helper()
		route := visible(client)
		current := call("GET", route, "", 200)
		body, err := json.Marshal(identity.GroupVisibilityChange{Revision: int64(current["revision"].(float64)), ActivationID: current["activationId"].(string), GroupIDs: ids})
		if err != nil {
			t.Fatal(err)
		}
		call("PUT", route, string(body), status)
		return string(body)
	}
	group := func() string {
		t.Helper()
		id := call("POST", base+"/groups", `{"displayName":"Private department"}`, 200)["id"].(string)
		call("PUT", base+"/groups/"+id+"/members/"+m.ID, `{"revision":1}`, 200)
		return id
	}
	a, b := group(), group()
	meta := jsonObject(t, f.call(f.browser, "GET", "/.well-known/openid-configuration", nil, nil))
	for _, name := range []string{"scopes_supported", "claims_supported"} {
		if !slices.Contains(meta[name].([]any), any("groups")) {
			t.Fatal(name)
		}
	}
	authorize := func(client string, member identity.Member, scope, prompt string) (string, string) {
		t.Helper()
		params := url.Values{"memberid_organization": {member.OrganizationID}}
		if prompt != "" {
			params.Set("prompt", prompt)
		}
		start, pkce := f.authorization(client, scope, params)
		f.status(start, 302)
		page := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
		if page.status == 303 {
			page = f.call(f.browser, "GET", page.header.Get("Location"), nil, nil)
		}
		f.status(page, 200)
		if strings.Contains(page.body, `id="phone"`) {
			page = f.verifyPhone(page)
		}
		consent := client == exampleClientID || prompt == "consent"
		if strings.Contains(page.body, "Private department") || strings.Contains(page.body, a) || strings.Contains(page.body, b) ||
			strings.Contains(page.body, "your group memberships") != (consent && strings.Contains(scope, "groups")) {
			t.Fatal("incorrect consent", client, scope, prompt)
		}
		if prompt == "consent" {
			refused := f.submit(page.body, "continue", url.Values{"member": {member.ID}})
			f.status(refused, 200)
			page = refused
		}
		result := f.exchange(client, f.complete(page, member.ID), pkce)
		f.status(result, 200)
		tokens := jsonObject(t, result)
		for _, field := range []string{"access_token", "id_token"} {
			claims := f.signedClaims(tokens[field].(string))
			if _, found := claims["groups"]; found {
				t.Fatal("memberships in", field)
			}
		}
		refresh, _ := tokens["refresh_token"].(string)
		return tokens["access_token"].(string), refresh
	}
	check := func(token, member string, want ...string) {
		t.Helper()
		response := f.userinfo(token)
		f.status(response, 200)
		info := jsonObject(t, response)
		if info["sub"] != member {
			t.Fatal("wrong subject")
		}
		if want == nil {
			if _, exists := info["groups"]; exists {
				t.Fatal("unexpected disclosure")
			}
			return
		}
		ids, ok := info["groups"].([]any)
		if !ok || len(ids) != len(want) || len(info) != 2 {
			t.Fatal("incorrect group result", len(ids), len(want), ok)
		}
		slices.Sort(want)
		for i, id := range want {
			if ids[i] != id {
				t.Fatal("wrong group at", i)
			}
		}
	}
	empty := []string{}
	access, refresh := authorize(exampleClientID, m, "openid groups offline_access", "")
	check(access, m.ID, empty...)
	old := save(exampleClientID, []string{b}, 200)
	call("PUT", path, old, 409)
	save(exampleClientID, []string{b, b}, 400)
	save(exampleClientID, []string{f.member.ID}, 404)
	check(access, m.ID, b)
	ungranted, _ := authorize(exampleClientID, m, "openid", "")
	check(ungranted, m.ID)
	owner, _ := authorize(exampleClientID, f.member, "openid groups", "")
	check(owner, f.member.ID, empty...)
	ownerNoScope, _ := authorize(exampleClientID, f.member, "openid", "")
	save(secondClientID, []string{a}, 200)
	second, _ := authorize(secondClientID, m, "openid groups", "")
	check(second, m.ID, a)
	prompted, _ := authorize(secondClientID, m, "openid groups", "consent")
	check(prompted, m.ID, a)
	narrowed := f.refresh(exampleClientID, refresh, "openid")
	f.status(narrowed, 200)
	check(jsonObject(t, narrowed)["access_token"].(string), m.ID)
	save(exampleClientID, []string{a, b}, 200)
	check(access, m.ID, a, b)
	check(ungranted, m.ID)
	check(owner, f.member.ID, empty...)
	route := base + "/groups/" + b
	removal := call("POST", route+"/members/preview", fmt.Sprintf(`{"revision":2,"remove":[%q]}`, m.ID), 200)
	effects := removal["effects"].([]any)
	if len(effects) != 1 || effects[0].(map[string]any)["kind"] != "visibility" {
		t.Fatal(effects)
	}
	check(access, m.ID, a, b)
	call("DELETE", route+"/members/"+m.ID, fmt.Sprintf(`{"revision":2,"removalReview":%q}`, removal["review"]), 200)
	check(access, m.ID, a)
	check(second, m.ID, a)
	check(owner, f.member.ID, empty...)
	call("PUT", route+"/members/"+m.ID, `{"revision":3}`, 200)
	check(access, m.ID, a, b)
	call("PUT", route, `{"revision":4,"displayName":"Renamed","description":""}`, 200)
	check(access, m.ID, a, b)
	preview := call("GET", route, "", 200)
	apps := preview["applications"].([]any)
	if len(apps) != 1 || apps[0].(map[string]any)["visibility"] != true || apps[0].(map[string]any)["admission"] != false {
		t.Fatal(preview)
	}
	call("DELETE", route, `{"revision":5,"memberCount":1}`, 409)
	call("DELETE", route, fmt.Sprintf(`{"revision":5,"memberCount":1,"applicationImpact":%q}`, preview["applicationImpact"]), 200)
	group()
	check(access, m.ID, a)
	save(exampleClientID, empty, 200)
	check(access, m.ID, empty...)
	check(second, m.ID, a)
	var events int
	if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM management_events WHERE action LIKE 'oidc.application.groupVisibility.%' AND target_uuid=$1 AND organization_id=$2", exampleClientID, m.OrganizationID).Scan(&events); err != nil || events != 4 {
		t.Fatal(events, err)
	}
	destination := call("POST", base+"/groups", `{"displayName":"Destination"}`, 200)["id"].(string)
	save(secondClientID, []string{a, destination}, 200)
	transfer := base + "/members/" + m.ID + "/groups"
	change := fmt.Sprintf(`"add":[{"id":%q,"revision":1}],"remove":[{"id":%q,"revision":2}]`, destination, a)
	plan := call("POST", transfer+"/preview", "{"+change+"}", 200)
	if len(plan["effects"].([]any)) != 2 {
		t.Fatal(plan)
	}
	check(second, m.ID, a)
	call("PATCH", transfer, fmt.Sprintf(`{%s,"review":%q}`, change, plan["review"]), 200)
	check(second, m.ID, destination)
	check(access, m.ID, empty...)
	// The disclosure limit applies only to the saved list. No cap applies
	// to the organization or the Member's memberships.
	var bulk []string
	if err := f.store.Database().QueryRow(ctx, `WITH made AS (
 INSERT INTO member_groups(id,organization_id,display_name) SELECT gen_random_uuid(),$1,'Synthetic' FROM generate_series(1,501) RETURNING id
 ) SELECT array_agg(id::text ORDER BY id) FROM made`, m.OrganizationID).Scan(&bulk); err != nil {
		t.Fatal(err)
	}
	join := func(ids []string) {
		t.Helper()
		if _, err := f.store.Database().Exec(ctx, `INSERT INTO member_group_memberships(organization_id,group_id,member_id)
 SELECT $1,unnest($2::uuid[]),$3`, m.OrganizationID, identity.ParseKeys[identity.MemberGroup](ids), m.ID); err != nil {
			t.Fatal(err)
		}
	}
	join(bulk[:2])
	save(secondClientID, bulk[:500], 200)
	call("PUT", base+"/application-identities/"+secondClientID+"/group-directory-read", `{"enabled":true}`, 200)
	directory := directoryRequests(t, f)
	routeBase := "/v1/organizations/" + m.OrganizationID + "/group-directory/"
	token := f.applicationToken(basicCredential(secondClientID, f.secret), m.OrganizationID, 200)
	directory(second, "POST", routeBase+"search", `{}`, 401)
	checkBoth := func() {
		t.Helper()
		check(second, m.ID, bulk[:2]...)
		var got []string
		var after any = ""
		for i := 0; i < 5; i++ {
			page := directory(token, "POST", routeBase+"search", fmt.Sprintf(`{"after":%q,"limit":100}`, after), 200)
			for _, row := range page["items"].([]any) {
				got = append(got, row.(map[string]any)["id"].(string))
			}
			after = page["nextAfter"]
		}
		if after != nil || !slices.Equal(got, bulk[:500]) {
			t.Fatal("expected exactly the 500 selected groups across five pages")
		}
	}
	checkBoth()
	save(secondClientID, bulk, 400)
	checkBoth()
	for _, count := range []int{100, 101} {
		body, err := json.Marshal(map[string]any{"groupIds": bulk[:count]})
		if err != nil {
			t.Fatal(err)
		}
		if count == 101 {
			directory(token, "POST", routeBase+"lookup", string(body), 400)
		} else if len(directory(token, "POST", routeBase+"lookup", string(body), 200)["items"].([]any)) != 100 {
			t.Fatal("incomplete batch")
		}
	}
	join(bulk[2:])
	check(second, m.ID, bulk[:500]...)
	current := call("GET", visible(secondClientID), "", 200)
	if current["revision"] != float64(4) || len(current["groups"].([]any)) != 500 {
		t.Fatal("oversize request changed policy")
	}
	stale := save(exampleClientID, []string{a}, 200)
	management := identity.NewManagementService(f.store, nil, nil, 0)
	for _, enabled := range []bool{false, true} {
		if err := management.SetOIDCEnablement(ctx, op, m.OrganizationID, exampleClientID, enabled); err != nil {
			t.Fatal(err)
		}
	}
	call("PUT", path, stale, 409)
	if policy := call("GET", path, "", 200); len(policy["groups"].([]any)) != 0 {
		t.Fatal("re-enrollment restored disclosure")
	}
	f.status(f.userinfo(access), 401)
	check(owner, f.member.ID, empty...)
	// An unavailable directory cannot be mistaken for a successful empty result.
	if _, err := f.store.Database().Exec(ctx, "ALTER TABLE oidc_visible_groups RENAME TO unavailable_visible_groups"); err != nil {
		t.Fatal(err)
	}
	failure := f.userinfo(second)
	f.status(failure, 503)
	if _, ok := directory(token, "POST", routeBase+"search", `{}`, 500)["items"]; ok {
		t.Fatal("unavailable group directory returned results")
	}
	if strings.Contains(failure.body, "groups") || failure.header.Get("WWW-Authenticate") != "" {
		t.Fatal("misleading failure")
	}
	check(ownerNoScope, f.member.ID)
}

// Model the old wire name on codes, access tokens and
// refresh tokens. Even a UserInfo audience cannot authorize disclosure.
func TestLegacyGroupsEvidenceCannotDisclose(t *testing.T) {
	f := newConfiguredFixture(t, true)
	ctx := t.Context()
	page, verifier := f.loginPage(exampleClientID, "openid groups offline_access")
	code := f.complete(f.verifyPhone(page), f.member.ID)
	first := f.exchange(exampleClientID, code, verifier)
	f.status(first, 200)
	tokens := jsonObject(t, first)
	access := tokens["access_token"].(string)
	f.status(f.userinfo(access), 200)
	old := func(table, condition string) {
		t.Helper()
		q := "UPDATE " + table + " SET data=data-'userInfoGroups' WHERE data ? 'userInfoGroups' AND " + condition
		tag, err := f.store.Database().Exec(ctx, q)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal(table, tag, err)
		}
	}
	old("oidc_access_tokens", "true")
	old("oidc_refresh_tokens", "true")
	f.status(f.userinfo(access), 401)
	f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
	page, verifier = f.loginPage(exampleClientID, "openid groups")
	code = f.complete(page, f.member.ID)
	old("authentication_requests", "code_hash IS NOT NULL AND consumed_at IS NULL")
	f.status(f.exchange(exampleClientID, code, verifier), 400)
	page, verifier = f.loginPage(registrationClientID, "openid groups")
	result := f.exchange(registrationClientID, f.complete(page, ""), verifier)
	f.status(result, 200)
	info := f.userinfo(jsonObject(t, result)["access_token"].(string))
	f.status(info, 200)
	if _, ok := jsonObject(t, info)["groups"]; ok {
		t.Fatal("factor-only subject disclosed groups")
	}
}

func TestPendingGroupsEvidenceCannotDisclose(t *testing.T) {
	f := newConfiguredFixture(t, true)
	page, _ := f.loginPage(exampleClientID, "openid groups")
	page = f.verifyPhone(page)
	tag, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_requests SET data=data-'userInfoGroups' WHERE data ? 'userInfoGroups' AND code_hash IS NULL AND consumed_at IS NULL")
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal(tag, err)
	}
	f.status(f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}}), 400)
}
