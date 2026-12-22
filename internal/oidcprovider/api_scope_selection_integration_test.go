//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Exercise the API's read, preview and save endpoints against signed
// tokens. No fixture writes an eligibility policy behind the administrator.
func TestAPIScopeSelectionAndIssuance(t *testing.T) {
	f := newAccessFixture(t)
	org, other := f.member.OrganizationID, f.otherMember.OrganizationID
	first := f.register(org, "https://purchases.example.test")
	second := f.register(org, "https://catalog.example.test")
	read, write, catalog := first.ScopeToken("read"), first.ScopeToken("write"), second.ScopeToken("read")
	a, b := first.ResourceURI, second.ResourceURI
	path := func(org, id string) string {
		return "/api/v1/organizations/" + org + "/api-access/" + exampleClientID + "/" + id
	}
	groups := "/api/v1/organizations/" + org + "/groups"
	group := func(name string) string {
		t.Helper()
		id := f.manage("POST", groups, `{"displayName":"`+name+`"}`, 200)["id"].(string)
		f.manage("PUT", groups+"/"+id+"/members/"+f.member.ID, `{"revision":1}`, 200)
		return id
	}
	left, right := group("Purchasers"), group("Substitutes")
	const upstream = `{"authority":"resource","scopes":["read","write"]},{"authority":"client","scopes":["read","write"]},`
	const all = `{"scope":"read","mode":"all"}`
	const closed = `{"scope":"write","mode":"selected","memberIds":[],"groupIds":[]}`
	direct := fmt.Sprintf(`{"scope":"write","mode":"selected","memberIds":[%q],"groupIds":[]}`, f.member.ID)
	both := fmt.Sprintf(`{"scope":"write","mode":"selected","memberIds":[],"groupIds":[%q,%q]}`, left, right)
	change := func(org, id, roles, choices string) string {
		t.Helper()
		return fmt.Sprintf(`{"expectedReview":%q,"decisions":[%s{"authority":"consumer","scopes":["read","write"],"selections":[%s]}]}`, f.review(org, id, 200), roles, choices)
	}
	preview := func(member identity.Member, id, body string) identity.APIScopePreview {
		t.Helper()
		raw, err := json.Marshal(f.manage("POST", path(member.OrganizationID, id)+"/preview/"+member.ID, body, 200))
		if err != nil {
			t.Fatal(err)
		}
		var result identity.APIScopePreview
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		if !result.Admitted || len(result.After) != 2 || result.After[0].Scope != "read" || result.After[1].Scope != "write" {
			t.Fatal(result)
		}
		return result
	}
	initial := f.review(org, first.ID, 200)
	target := path(org, first.ID)
	f.manage("PUT", target, `{"expectedReview":"`+initial+`","decisions":[`+upstream+`{"authority":"consumer","scopes":["read","write"]}]}`, 400)
	f.manage("PUT", target, change(org, first.ID, upstream, all+`,{"scope":"write","mode":"selected","mode":"all"}`), 400)
	if f.review(org, first.ID, 200) != initial {
		t.Fatal("partially committed approval")
	}
	bulk := change(org, first.ID, upstream, all+","+both)
	if p := preview(f.member, first.ID, bulk); len(p.Before) != 0 || !p.After[0].Eligible || !p.After[1].Eligible || len(p.After[1].GroupIDs) != 2 {
		t.Fatal(p)
	}
	f.manage("PUT", target, bulk, 200)
	f.manage("POST", target+"/preview/"+f.member.ID, bulk, 409)
	f.manage("PUT", path(org, second.ID), change(org, second.ID, upstream, all+","+closed), 200)
	f.manage("PUT", path(other, second.ID), change(other, second.ID, "", all+","+closed), 200)
	// South cannot read purchases, but can read the namesake catalog scope.
	restricted := change(other, first.ID, "", `{"scope":"read","mode":"selected","memberIds":[],"groupIds":[]},`+closed)
	if p := preview(f.otherMember, first.ID, restricted); p.After[0].Eligible || p.After[1].Eligible {
		t.Fatal(p)
	}
	f.manage("PUT", path(other, first.ID), restricted, 200)
	if p := preview(f.otherMember, second.ID, change(other, second.ID, "", "")); !p.After[0].Eligible {
		t.Fatal(p)
	}
	verifier := f.verifierFor(first, org)
	issue := func() (string, string) { return f.apiCode(f.member, read+" "+write+" "+catalog, a, b) }
	mixed, next := f.selectToken(apiCodeForm(issue()), a, "", read+" "+write)
	pending := apiCodeForm(issue())
	edit := change(org, first.ID, "", direct)
	if p := preview(f.member, first.ID, edit); !p.After[1].Direct || len(p.After[1].GroupIDs) != 0 || len(p.Before[1].GroupIDs) != 2 {
		t.Fatal(p)
	}
	f.manage("PUT", target, edit, 200)
	if f.introspect(verifier, mixed, 200, false)["active"] != true {
		t.Fatal("switching paths interrupted access")
	}
	edit = change(org, first.ID, "", closed)
	if p := preview(f.member, first.ID, edit); !p.Before[1].Eligible || p.After[1].Eligible || !p.After[0].Eligible {
		t.Fatal(p)
	}
	f.manage("PUT", target, edit, 200)
	f.manage("PUT", target, change(org, first.ID, "", direct), 200)
	if f.introspect(verifier, mixed, 200, false)["active"] != false {
		t.Fatal("restored path revived a token")
	}
	for _, form := range []url.Values{pending, next} {
		f.expectSelectionError(form, a, write, "invalid_scope")
		_, rotated := f.selectToken(form, a, "", read)
		f.selectToken(rotated, b, "", catalog)
	}
	f.selectToken(apiCodeForm(issue()), a, "", read+" "+write)
	// Select the excluded Member in the shared browser. Only the matching
	// catalog recipient should reach consent and token issuance.
	page, proof := f.scopeLogin(other, read+" "+write+" "+catalog, "consent", a, b)
	f.status(page, 200)
	if strings.Contains(page.body, a) || strings.Contains(page.body, write) || !strings.Contains(page.body, catalog) {
		t.Fatal("consent disagrees with preview")
	}
	control := apiCodeForm(f.complete(page, f.otherMember.ID), proof)
	f.expectSelectionError(control, a, "", "invalid_target")
	f.selectToken(control, b, "", catalog)

	// A second application starts with all eligible Members for the same
	// permission. The first application's empty list is private and intact.
	f.clientID = secondClientID
	f.decide(org, first.ID, `[{"authority":"resource","scopes":["read"]}]`, 200)
	approve := func() {
		t.Helper()
		body := fmt.Sprintf(`{"expectedReview":%q,"decisions":[{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"],"selections":[%s]}]}`, f.review(other, first.ID, 200), all)
		f.manage("PUT", appRoot+other+"/api-access/"+secondClientID+"/"+first.ID, body, 200)
	}
	approve()
	issueSecond := func() string {
		t.Helper()
		start, verifier := f.authorization(secondClientID, "openid "+read, url.Values{"resource": {a}, "prompt": {"consent"}})
		page := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
		f.status(page, 200)
		result := f.exchange(secondClientID, f.complete(page, f.otherMember.ID), verifier)
		f.status(result, 200)
		return jsonObject(t, result)["access_token"].(string)
	}
	check := f.verifierFor(first, other)
	token := issueSecond()
	if f.introspect(check, token, 200, false)["active"] != true {
		t.Fatal("second client inherited a restriction")
	}
	f.decide(other, first.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	approve()
	if f.introspect(check, token, 200, false)["active"] != false || f.introspect(check, issueSecond(), 200, false)["active"] != true {
		t.Fatal("reapproval must only allow new access")
	}
	f.clientID = exampleClientID
	if p := preview(f.otherMember, first.ID, change(other, first.ID, "", "")); p.After[0].Eligible || p.After[1].Eligible {
		t.Fatal("a second client broadened an existing restriction")
	}
}

func TestAPIScopeSelectionCorrection(t *testing.T) {
	ctx, f := t.Context(), newAccessFixture(t)
	org, member := f.member.OrganizationID, f.member.ID
	provider, apps := enableDingTalk(t, f.fixture, true)
	app, err := apps.Inspect(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "dingtalk", app.ProviderID, "example-union")
	if err != nil {
		t.Fatal(err)
	}
	binding, err := f.store.BindFactor(ctx, identity.OperatorPrincipal(), org, member, factor.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := f.service.dingtalk.Verify(ctx, app.LoginContext(), "synthetic-code")
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, f.store.Database(), func(tx pgx.Tx) error {
		_, err := f.service.dingtalk.Admit(ctx, tx, proof)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/organizations/" + org
	path := base + "/members/" + member
	preview := func(body string) string {
		t.Helper()
		return f.manage("POST", path+"/lifecycle/preview", body, 200)["confirmation"].(string)
	}
	commit := func(body, key string, status int) {
		t.Helper()
		f.manage("PUT", path+"/lifecycle", strings.TrimSuffix(body, "}")+`,"confirmation":"`+key+`"}`, status)
	}
	assign := `{"action":"assign","authority":"` + binding.ID + `"}`
	commit(assign, preview(assign), 200)
	g := f.manage("POST", base+"/groups", `{"displayName":"Readers"}`, 200)["id"].(string)
	f.manage("PUT", base+"/groups/"+g+"/members/"+member, `{"revision":1}`, 200)
	r := f.register(org, "https://reports.example.test")
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	f.decide(org, r.ID, fmt.Sprintf(`[{"authority":"resource","scopes":["read","write"]},{"authority":"client","scopes":["read","write"]},
 {"authority":"consumer","scopes":["read","write"],"selections":[
 {"scope":"read","mode":"selected","memberIds":[%q],"groupIds":[%q]},
 {"scope":"write","mode":"selected","memberIds":[%q],"groupIds":[]}]}]`, member, g, member), 200)
	key := f.verifierFor(r, org)
	issue := func() url.Values { return apiCodeForm(f.apiCode(f.member, read+" "+write, r.ResourceURI)) }
	pending := issue()
	old, refresh := f.selectToken(issue(), r.ResourceURI, "", read+" "+write)
	for _, observation := range []error{dingtalk.ErrNotMember, nil} {
		provider.directoryError = observation
		if _, err := f.service.directory.Reconcile(ctx, org); err != nil {
			t.Fatal(err)
		}
	}
	lifecycle := func() map[string]any {
		t.Helper()
		return f.manage("GET", path+"?view=detail", "", 200)["lifecycle"].(map[string]any)
	}
	state := lifecycle()
	choices := state["apiScopes"].([]any)
	if len(choices) != 2 || state["formerAdministrator"] != true {
		t.Fatal(state)
	}
	var pick string
	for _, raw := range choices {
		item := raw.(map[string]any)
		if item["scope"] == "read" && item["resourceId"] == r.ID && item["clientId"] == exampleClientID {
			pick = item["review"].(string)
		}
	}
	body := fmt.Sprintf(`{"action":"correct","groupIds":[%q],"clientIds":[],"apiScopeReviews":[%q]}`, g, pick)
	stale := preview(body)
	f.manage("PUT", base+"/groups/"+g, `{"revision":3,"displayName":"Reviewers"}`, 200)
	commit(body, stale, 409)
	commit(body, preview(body), 200)
	if current := lifecycle(); current["departureId"] != nil || current["apiScopes"] != nil {
		t.Fatal("correction left an open snapshot")
	}
	var administrator bool
	if err := f.store.Database().QueryRow(ctx, "SELECT EXISTS(SELECT FROM administrators WHERE member_id=$1)", member).Scan(&administrator); err != nil || administrator {
		t.Fatal("role restored", err)
	}
	if f.introspect(key, old, 200, false)["active"] != false {
		t.Fatal("retired token active after correction")
	}
	f.expectSelectionError(pending, r.ResourceURI, "", "invalid_grant")
	f.expectSelectionError(refresh, r.ResourceURI, "", "invalid_grant")
	view := f.manage("GET", base+"/api-access/"+exampleClientID+"/"+r.ID, "", 200)
	decision := view["decisions"].([]any)[2].(map[string]any)
	for _, raw := range decision["selections"].([]any) {
		item := raw.(map[string]any)
		want := 0
		if item["scope"] == "read" {
			want = 1
		}
		if len(item["memberIds"].([]any)) != want || len(item["groupIds"].([]any)) != want {
			t.Fatal(item)
		}
	}
	// Authenticate again with the verified source in a fresh browser.
	f.browser = browserClient()
	_, _, callbackPath := beginDingTalk(t, f.fixture, exampleClientID, "openid", org)
	login := f.call(f.browser, "GET", callbackPath, nil, nil)
	f.status(login, 303)
	f.selectToken(apiCodeForm(f.apiCode(f.member, read, r.ResourceURI)), r.ResourceURI, "", read)
	denied, _ := f.scopeLogin(org, write, "", r.ResourceURI)
	requireAuthorizationError(t, denied, "access_denied")
}
