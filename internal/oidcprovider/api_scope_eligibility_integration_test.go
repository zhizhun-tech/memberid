//go:build integration

package oidcprovider

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

const bothAPIScopes = `[{"authority":"resource","scopes":["read","write"]},{"authority":"client","scopes":["read","write"]},{"authority":"consumer","scopes":["read","write"]}]`

func (f *accessFixture) selectScope(org string, r identity.APIResource, scope string, members, groups []string) {
	f.t.Helper()
	identity.SetAPIScopeFixture(f.t, f.store, org, exampleClientID, r.ID, scope, true, members, groups)
}

func (f *accessFixture) scopeRequest(form url.Values, target, subset string) reply {
	f.t.Helper()
	params := url.Values{"resource": {target}}
	for k, v := range form {
		params[k] = v
	}
	if subset != "" {
		params.Set("scope", subset)
	}
	return f.call(browserClient(), "POST", "/oauth/token", params, map[string]string{"Authorization": basicCredential(exampleClientID, f.secret)})
}

func apiCodeForm(code, proof string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {proof}, "redirect_uri": {callback}}
}

func apiRefreshForm(secret string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {secret}}
}

func (f *accessFixture) expectSelectionError(form url.Values, target, subset, want string) {
	f.t.Helper()
	r := f.scopeRequest(form, target, subset)
	f.status(r, 400)
	if got := jsonObject(f.t, r)["error"]; got != want {
		f.t.Fatalf("selection error %v, want %s", got, want)
	}
}

func expectedAPIClaims(target, scopes string) (string, string, string) {
	id, _, api := strings.Cut(scopes, "/")
	if !api {
		return target, scopes, scopes
	}
	return id, strings.ReplaceAll(scopes, id+"/", ""), strings.ReplaceAll(scopes, id+"/", target+"/")
}

func (f *accessFixture) selectToken(form url.Values, target, subset, want string) (string, url.Values) {
	f.t.Helper()
	r := f.scopeRequest(form, target, subset)
	f.status(r, 200)
	tokens := jsonObject(f.t, r)
	raw := tokens["access_token"].(string)
	claims := f.signedClaims(raw)
	aud, local, full := expectedAPIClaims(target, want)
	if tokens["scope"] != full || claims["scope"] != local || !slices.Equal(claims["aud"].([]any), []any{aud}) || claims["groups"] != nil {
		f.t.Fatalf("unexpected scope or recipient: %v / %v / %v", tokens["scope"], claims["scope"], claims["aud"])
	}
	secret, _ := tokens["refresh_token"].(string)
	return raw, apiRefreshForm(secret)
}

func TestAPIScopeContinuity(t *testing.T) {
	f := newAccessFixture(t)
	org := f.member.OrganizationID
	first := f.register(org, "https://purchases.example.test")
	second := f.register(org, "https://catalog.example.test")
	a, b := first.ResourceURI, second.ResourceURI
	read, write, catalog := first.ScopeToken("read"), first.ScopeToken("write"), second.ScopeToken("read")
	f.decide(org, first.ID, bothAPIScopes, 200)
	f.decide(org, second.ID, bothAPIScopes, 200)
	verifier := f.verifierFor(first, org)
	path := "/api/v1/organizations/" + org + "/groups/"
	group := func(name string) string {
		t.Helper()
		id := f.manage("POST", strings.TrimSuffix(path, "/"), `{"displayName":"`+name+`"}`, 200)["id"].(string)
		f.manage("PUT", path+id+"/members/"+f.member.ID, `{"revision":1}`, 200)
		return id
	}
	left, right := group("Purchasers"), group("Substitutes")
	f.selectScope(org, first, "write", nil, []string{left, right})
	authorize := func() url.Values { return apiCodeForm(f.apiCode(f.member, read+" "+write+" "+catalog, a, b)) }
	pending := authorize()
	catalogToken, refresh := f.selectToken(authorize(), b, "", catalog)
	earlier := refresh
	mixed, refresh := f.selectToken(refresh, a, "", read+" "+write)
	retained, refresh := f.selectToken(refresh, a, read, read)
	independent, other := f.selectToken(apiCodeForm(f.apiCode(f.member, read, a)), a, "", read)
	active := func(key, token string, want bool) {
		t.Helper()
		if got := f.introspect(key, token, 200, false)["active"]; got != want {
			t.Fatalf("online status %v, want %v", got, want)
		}
	}
	f.manage("DELETE", path+left+"/members/"+f.member.ID, `{"revision":2}`, 200)
	active(verifier, mixed, true)
	_, refresh = f.selectToken(refresh, a, "", read+" "+write)
	f.manage("DELETE", path+right+"/members/"+f.member.ID, `{"revision":2}`, 200)
	f.manage("PUT", path+right+"/members/"+f.member.ID, `{"revision":3}`, 200)
	active(verifier, mixed, false)
	active(verifier, retained, true)
	active(verifier, independent, true)
	active(f.verifierFor(second, org), catalogToken, true)
	if c, err := verifyAPIJWT(mixed, f.server.URL, f.service.configuration.JWKS(), first, f.service.now()); err != nil || c.Scope != "read write" {
		t.Fatal("offline signature changed", err)
	}
	for _, form := range []url.Values{pending, earlier, refresh} {
		for _, subset := range []string{read + " " + write, write, read + " " + read, catalog} {
			f.expectSelectionError(form, a, subset, "invalid_scope")
		}
		_, next := f.selectToken(form, a, "", read)
		_, next = f.selectToken(next, b, "", catalog)
		f.expectSelectionError(next, a, write, "invalid_scope")
		f.selectToken(next, a, "", read)
	}
	f.selectToken(other, a, "", read)
	// Swapping paths in one update preserves continuity. Group deletion
	// must revoke only when no direct or other group path survives.
	fresh, next := f.selectToken(authorize(), a, write, write)
	f.selectScope(org, first, "write", []string{f.member.ID}, nil)
	active(verifier, fresh, true)
	f.selectScope(org, first, "write", nil, []string{right})
	impact := f.manage("GET", path+right, "", 200)["applicationImpact"].(string)
	f.manage("DELETE", path+right, `{"revision":4,"memberCount":1}`, 409)
	f.manage("DELETE", path+right, `{"revision":4,"memberCount":1,"applicationImpact":"`+impact+`"}`, 200)
	active(verifier, fresh, false)
	f.selectToken(next, a, "", read)
}

func TestBatchRosterScopeLoss(t *testing.T) {
	f := newAccessFixture(t)
	org := f.member.OrganizationID
	other, err := f.store.CreateMember(t.Context(), identity.OperatorPrincipal(), org, "Alternate")
	if err != nil {
		t.Fatal(err)
	}
	r := f.register(org, "https://batch.example.test")
	f.decide(org, r.ID, bothAPIScopes, 200)
	path := "/api/v1/organizations/" + org + "/groups"
	id := f.manage("POST", path, `{"displayName":"Editors"}`, 200)["id"].(string)
	ids := `["` + f.member.ID + `","` + other.ID + `"]`
	f.manage("PATCH", path+"/"+id+"/members", `{"revision":1,"add":`+ids+`}`, 200)
	f.selectScope(org, r, "write", []string{other.ID}, []string{id})
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	token, refresh := f.selectToken(apiCodeForm(f.apiCode(f.member, read+" "+write, r.ResourceURI)), r.ResourceURI, "", read+" "+write)
	verifier := f.verifierFor(r, org)
	preview := f.manage("POST", path+"/"+id+"/members/preview", `{"revision":2,"remove":`+ids+`}`, 200)
	effects := preview["effects"].([]any)
	if len(effects) != 2 {
		t.Fatal(effects)
	}
	for _, row := range effects {
		e := row.(map[string]any)
		if e["resourceId"] != r.ID || e["scope"] != "write" || e["direct"] != (e["memberId"] == other.ID) {
			t.Fatal(e)
		}
	}
	f.manage("PATCH", path+"/"+id+"/members", `{"revision":2,"remove":`+ids+`,"removalReview":"`+preview["review"].(string)+`"}`, 200)
	if f.introspect(verifier, token, 200, false)["active"] != false {
		t.Fatal("online access survived the loss of the last matching group")
	}
	f.selectToken(refresh, r.ResourceURI, "", read)
	scopes, err := identity.EligibleAPIScopes(t.Context(), f.store.Database(), org, exampleClientID, r.ID, other.ID, []string{"write"}, 0)
	if err != nil || !slices.Equal(scopes, []string{"write"}) {
		t.Fatal(scopes, err)
	}
}

func TestAPIScopeConcurrentRotation(t *testing.T) {
	f := newAccessFixture(t)
	org := f.member.OrganizationID
	api := f.register(org, "https://purchases.example.test")
	f.decide(org, api.ID, bothAPIScopes, 200)
	target, read, write := api.ResourceURI, api.ScopeToken("read"), api.ScopeToken("write")
	key := f.verifierFor(api, org)
	issue := func() url.Values {
		t.Helper()
		_, refresh := f.selectToken(apiCodeForm(f.apiCode(f.member, read+" "+write, target)), target, "", read+" "+write)
		return refresh
	}
	first, independent := issue(), issue()
	results := make(chan reply, 2)
	go func() { results <- f.scopeRequest(first, target, "") }()
	f.selectScope(org, api, "write", nil, nil)
	response := <-results
	f.status(response, 200)
	result := jsonObject(t, response)
	// Either the issuer held the shared lock first, or withdrawal won.
	scope := result["scope"]
	if scope != target+"/read" && scope != target+"/read "+target+"/write" {
		t.Fatal("unexpected concurrent scope", scope)
	}
	if f.introspect(key, result["access_token"].(string), 200, false)["active"] != (scope == target+"/read") {
		t.Fatal("concurrently issued token bypassed withdrawal")
	}
	next := apiRefreshForm(result["refresh_token"].(string))
	for range 2 {
		go func() { results <- f.scopeRequest(next, target, "") }()
	}
	for range 2 {
		response := <-results
		f.status(response, 200)
		issued := jsonObject(t, response)
		if issued["scope"] != target+"/read" {
			t.Fatal("concurrent replacement recovered write")
		}
		f.selectToken(apiRefreshForm(issued["refresh_token"].(string)), target, "", read)
	}
	f.expectSelectionError(first, target, write, "invalid_scope")
	f.selectToken(first, target, "", read)
	f.selectToken(independent, target, "", read)
}

func TestAPIScopeLastUse(t *testing.T) {
	f := newAccessFixture(t)
	org := f.member.OrganizationID
	r := f.register(org, "https://purchases.example.test")
	target, info, read := r.ResourceURI, f.server.URL+identity.UserInfoPath, r.ScopeToken("read")
	f.decide(org, r.ID, bothAPIScopes, 200)
	issue := func() url.Values { return apiCodeForm(f.apiCode(f.member, read, target)) }
	pending := issue()
	token, refresh := f.selectToken(issue(), target, "", read)
	other := apiCodeForm(f.apiCode(f.member, "profile "+read, target, info))
	_, remaining := f.selectToken(apiCodeForm(f.apiCode(f.member, "profile "+read, target, info)), target, "", read)
	f.selectScope(org, r, "read", nil, nil)
	f.requireAPIGrantRevoked(token)
	f.selectScope(org, r, "read", []string{f.member.ID}, nil)
	for _, form := range []url.Values{pending, refresh} {
		f.expectSelectionError(form, target, "", "invalid_grant")
	}
	for _, form := range []url.Values{other, remaining} {
		f.expectSelectionError(form, target, read, "invalid_target")
		raw, next := f.selectToken(form, info, "", "openid profile")
		f.status(f.userinfo(raw), 200)
		f.expectSelectionError(next, target, "", "invalid_target")
		f.selectToken(next, info, "openid", "openid")
	}
	f.selectToken(issue(), target, "", read)
}

func (f *accessFixture) scopeLogin(org, scope, prompt string, targets ...string) (reply, string) {
	f.t.Helper()
	params := url.Values{"memberid_organization": {org}, "resource": targets}
	if prompt != "" {
		params.Set("prompt", prompt)
	}
	r, proof := f.authorization(exampleClientID, "openid "+scope, params)
	for i := 0; i < 5 && !strings.HasPrefix(r.header.Get("Location"), callback) && (r.status == 302 || r.status == 303); i++ {
		r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	}
	return r, proof
}

func TestAPIScopeUnfinishedSignIn(t *testing.T) {
	f := newAccessFixture(t)
	m := f.otherMember
	org := m.OrganizationID
	api := f.register(f.member.OrganizationID, "https://purchases.example.test")
	f.decide(f.member.OrganizationID, api.ID, bothAPIScopes, 200)
	f.decide(org, api.ID, `[{"authority":"consumer","scopes":["read","write"]}]`, 200)
	f.selectScope(org, api, "read", []string{m.ID}, nil)
	read := api.ScopeToken("read")
	f.browser = browserClient()
	eventSQL(t, f.fixture, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	page, _ := f.scopeLogin(org, read, "login", api.ResourceURI)
	f.status(page, 200)
	// No Member has been selected yet. Advance the same sign-in floor as
	// departure and rehire, without changing the direct scope assignment.
	for _, blocked := range []bool{true, false} {
		if _, err := f.store.SetManualBlock(t.Context(), identity.OperatorPrincipal(), org, m.ID, blocked); err != nil {
			t.Fatal(err)
		}
	}
	sent := f.submit(page.body, "send", url.Values{"phone": {"19900000001"}})
	f.status(sent, 200)
	verified := f.submit(sent.body, "verify", url.Values{"code": {f.sender.latest()}})
	if verified.status == 200 && strings.Contains(verified.body, read) && strings.Contains(verified.body, `name="member"`) {
		t.Fatal("a fresh sign-in revived the pending API consent")
	}
	requireAuthorizationError(t, verified, "access_denied")
	f.selectToken(apiCodeForm(f.apiCode(m, read, api.ResourceURI)), api.ResourceURI, "", read)
}

func TestAPIScopeConsent(t *testing.T) {
	f := newAccessFixture(t)
	org, other := f.member.OrganizationID, f.otherMember.OrganizationID
	first := f.register(org, "https://purchases.example.test")
	second := f.register(org, "https://catalog.example.test")
	a, b := first.ResourceURI, second.ResourceURI
	read, write, catalog := first.ScopeToken("read"), first.ScopeToken("write"), second.ScopeToken("read")
	for _, api := range []identity.APIResource{first, second} {
		f.decide(org, api.ID, bothAPIScopes, 200)
		f.decide(other, api.ID, `[{"authority":"consumer","scopes":["read","write"]}]`, 200)
	}
	before, verifier := f.scopeLogin(org, read+" "+write, "consent", a)
	f.status(before, 200)
	f.selectScope(org, first, "write", nil, nil)
	f.selectScope(org, first, "write", []string{f.member.ID}, nil)
	pending := apiCodeForm(f.complete(before, f.member.ID), verifier)
	f.expectSelectionError(pending, a, write, "invalid_scope")
	f.selectToken(pending, a, "", read)
	f.selectScope(org, first, "write", nil, nil)
	for _, invalid := range []string{write + " " + write, read + " " + first.ScopeToken("missing")} {
		result, _ := f.scopeLogin(org, invalid, "none", a)
		requireAuthorizationError(t, result, "invalid_scope")
	}
	for _, prompt := range []string{"", "none"} {
		denied, _ := f.scopeLogin(org, write, prompt, a)
		requireAuthorizationError(t, denied, "access_denied")
	}
	silent, existing := f.scopeLogin(org, read+" "+write, "none", a)
	f.selectToken(apiCodeForm(consentedCode(t, silent), existing), a, "", read)
	page, proof := f.scopeLogin(org, write+" "+catalog, "consent", a, b)
	f.status(page, 200)
	if strings.Contains(page.body, write) || strings.Contains(page.body, a) || !strings.Contains(page.body, catalog) {
		t.Fatal("consent included ineligible permissions or recipients")
	}
	f.selectScope(org, first, "write", []string{f.member.ID}, nil)
	form := apiCodeForm(f.complete(page, f.member.ID), proof)
	f.expectSelectionError(form, a, "", "invalid_target")
	f.selectToken(form, b, "", catalog)
	f.selectScope(org, first, "write", nil, nil)
	f.decide(org, first.ID, `[{"authority":"consumer","scopes":["read","write"],"preauthorized":true}]`, 200)
	silent, proof = f.scopeLogin(org, read+" "+write, "none", a)
	u, err := url.Parse(silent.header.Get("Location"))
	if err != nil || u.Query().Get("code") == "" {
		t.Fatal("preauthorized partial request failed", err)
	}
	f.selectToken(apiCodeForm(u.Query().Get("code"), proof), a, "", read)
	prompt, _ := f.scopeLogin(org, read+" "+write, "consent", a)
	f.status(prompt, 200)
	if strings.Contains(prompt.body, write) || !strings.Contains(prompt.body, read) {
		t.Fatal("forced consent was not narrowed")
	}
	// The same subject factor in a different organization has its own policy.
	otherToken, _ := f.selectToken(apiCodeForm(f.apiCode(f.otherMember, read+" "+write+" "+catalog, a, b)), a, "", read+" "+write)
	if f.signedClaims(otherToken)["org_id"] != other {
		t.Fatal("cross-organization grant")
	}
	// Scope eligibility cannot substitute for application admission.
	base := "/api/v1/organizations/" + other
	path := base + "/oidc-applications/" + exampleClientID + "/member-admission"
	activation := f.manage("GET", path, "", 200)["activationId"].(string)
	f.manage("PUT", path, `{"revision":1,"mode":"selected","memberIds":[],"groupIds":[],"activationId":"`+activation+`"}`, 200)
	group := f.manage("POST", base+"/groups", `{"displayName":"Readers"}`, 200)["id"].(string)
	f.selectScope(other, first, "read", nil, []string{group})
	f.manage("PUT", base+"/groups/"+group+"/members/"+f.otherMember.ID, `{"revision":1}`, 200)
	denied, _ := f.scopeLogin(other, read, "none", a)
	requireAuthorizationError(t, denied, "interaction_required")
}
