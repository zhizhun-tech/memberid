//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type accessFixture struct {
	*fixture
	clientID string
	manage   func(string, string, string, int) map[string]any
	review   func(string, string, int) string
	decide   func(string, string, string, int)
}

func newAccessFixture(t *testing.T) *accessFixture {
	return accessPolicyFixture(t, true)
}

func accessPolicyFixture(t *testing.T, allowMembers bool) *accessFixture {
	f := newConfiguredFixture(t, true)
	f.shareExampleApplication(true)
	if allowMembers {
		// These scenarios exercise personal consent. Organizations must
		// explicitly opt in after both fresh installation and upgrade.
		eventSQL(t, f, "UPDATE organizations SET api_consent_policy='members',api_consent_revision=2")
	}
	ctx, op := t.Context(), identity.OperatorPrincipal()
	system := f.store.SystemOrganizationID()
	root, err := f.store.CreateMember(ctx, op, system, "Administrator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.BindFactor(ctx, op, system, root.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	for _, member := range []identity.Member{root, f.member} {
		if err := f.store.SetAdministrator(ctx, op, member.OrganizationID, member.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	// Start the browser under the first Member so they can revoke their own grants.
	f.tokens()
	server := adminFixture(t, f)
	manager := *f
	server.signIn(&manager, root.ID)
	a := &accessFixture{fixture: f, clientID: exampleClientID}
	a.manage = func(method, path, body string, status int) map[string]any {
		t.Helper()
		return server.request(method, path, body, status)
	}
	path := func(org, id string) string {
		return "/api/v1/organizations/" + org + "/api-access/" + a.clientID + "/" + id
	}
	read := func(org, id string, status int) identity.APIAccessReview {
		t.Helper()
		result := server.request("GET", path(org, id), "", status)
		if status != 200 {
			return identity.APIAccessReview{}
		}
		if result["resourceId"] != id || result["clientId"] != a.clientID || result["organizationId"] != org {
			t.Fatal(result)
		}
		var view identity.APIAccessReview
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &view); err != nil {
			t.Fatal(err)
		}
		return view
	}
	a.review = func(org, id string, status int) string { return read(org, id, status).Review }
	a.decide = func(org, id, decisions string, status int) {
		t.Helper()
		view := read(org, id, 200)
		key := view.Review
		// Existing scenarios approve all admitted Members for newly added
		// scopes. Never reset a list on a retained approval or waiver edit.
		var change identity.APIAccessChange
		change.ExpectedReview = key
		if err := json.Unmarshal([]byte(decisions), &change.Decisions); err != nil {
			t.Fatal(err)
		}
		var current []string
		for _, d := range view.Decisions {
			if d.Authority == "consumer" {
				current = d.Scopes
			}
		}
		for i, d := range change.Decisions {
			if d.Authority == "consumer" && d.Selections == nil {
				for _, name := range d.Scopes {
					if slices.Contains(current, name) {
						continue
					}
					change.Decisions[i].Selections = append(change.Decisions[i].Selections, identity.APIScopeSelection{Scope: name, Mode: "all", MemberIDs: []string{}, GroupIDs: []string{}})
				}
			}
		}
		raw, err := json.Marshal(change)
		if err != nil {
			t.Fatal(err)
		}
		data := string(raw)
		server.request("PUT", path(org, id), data, status)
		if status == 200 && a.review(org, id, 200) != key {
			server.request("PUT", path(org, id), data, 409)
		}
	}
	return a
}

func (f *fixture) seedAPIDomain(owner, host string) {
	f.t.Helper()
	if _, err := f.store.Database().Exec(f.t.Context(), `INSERT INTO organization_domains(organization_id,name,verified_at)
 VALUES($1,$2,now()) ON CONFLICT DO NOTHING`, identity.ParseKey[identity.Organization](owner), host); err != nil {
		f.t.Fatal(err)
	}
}

func (a *accessFixture) register(owner, uri string) identity.APIResource {
	a.t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		a.t.Fatal(err)
	}
	a.seedAPIDomain(owner, u.Hostname())
	resource, err := identity.NewManagementService(a.store, nil, nil, 0).CreateAPIResource(a.t.Context(), identity.OperatorPrincipal(), owner, a.server.URL, identity.APIResourceInput{
		DisplayName: "Reports", ResourceURI: &uri, Scopes: []identity.APIScope{{Name: "read", Description: "Read totals"}, {Name: "write", Description: "Update reports"}},
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return resource
}

func (a *accessFixture) apiCode(m identity.Member, scopes string, targets ...string) (string, string) {
	a.t.Helper()
	return a.apiCodeWithPolicy(m, scopes, targets, "", nil)
}

func (a *accessFixture) apiCodeWithPolicy(m identity.Member, scopes string, targets []string, policy string, details []string) (string, string) {
	a.t.Helper()
	params := url.Values{"resource": targets, "memberid_organization": {m.OrganizationID}, "prompt": {"consent"}}
	if policy != "" {
		params.Set("memberid_delegation", policy)
	}
	r, verifier := a.authorization(exampleClientID, "openid offline_access "+scopes, params)
	a.status(r, 302)
	page := a.call(a.browser, "GET", r.header.Get("Location"), nil, nil)
	if page.status == 303 {
		page = a.call(a.browser, "GET", page.header.Get("Location"), nil, nil)
	}
	a.status(page, 200)
	page = a.selectOrganization(page, m.OrganizationID)
	if !strings.Contains(page.body, `name="member"`) {
		page = a.verifyPhone(page)
	}
	for _, detail := range details {
		if !strings.Contains(page.body, detail) {
			a.t.Fatal("delegation missing from consent", detail)
		}
	}
	for _, item := range append(append([]string{exampleClientID, "Read totals", "offline access", `value="yes" required`}, targets...), strings.Fields(scopes)...) {
		if !strings.Contains(page.body, item) {
			a.t.Fatalf("consent missing %q", item)
		}
	}
	missing := a.submit(page.body, "continue", url.Values{"member": {m.ID}})
	a.status(missing, 200)
	if !strings.Contains(missing.body, "Approve the requested API permissions") || strings.Contains(missing.body, "offlineConsent") {
		a.t.Fatal("expected one informed decision")
	}
	result := a.submit(missing.body, "continue", url.Values{"member": {m.ID}, "consent": {"yes"}})
	a.status(result, 303)
	result = a.call(a.browser, "GET", result.header.Get("Location"), nil, nil)
	a.status(result, 302)
	uri, err := url.Parse(result.header.Get("Location"))
	if err != nil || uri.Query().Get("code") == "" {
		a.t.Fatal("no authorization code")
	}
	return uri.Query().Get("code"), verifier
}

// Online eligibility can also reject a stale token. Check the stored grant
// separately so these tests detect a missed revocation at mutation time.
func (a *accessFixture) requireAPIGrantRevoked(token string) {
	a.t.Helper()
	var revoked bool
	tokenID := a.signedClaims(token)["jti"].(string)
	err := a.store.Database().QueryRow(a.t.Context(), `SELECT g.revoked_at IS NOT NULL
        FROM oidc_grants g JOIN oidc_access_tokens t ON t.grant_id=g.id WHERE t.id=$1`, identity.ParseRuntimeUUID(tokenID)).Scan(&revoked)
	if err != nil || !revoked {
		a.t.Fatal("API grant was not revoked", err)
	}
}

func TestAPIAccessInventory(t *testing.T) {
	a := newAccessFixture(t)
	owner, err := a.store.CreateOrganization(t.Context(), identity.OperatorPrincipal(), "Reports owner")
	if err != nil {
		t.Fatal(err)
	}
	first, second := a.member.OrganizationID, a.otherMember.OrganizationID
	list := func(org, q string) map[string]any {
		t.Helper()
		return a.manage("GET", appRoot+org+"/api-access"+q, "", 200)
	}
	ids := []string{}
	for i := range 21 {
		r := a.register(owner.ID, fmt.Sprintf("https://reports.example.test/%d", i))
		ids = append(ids, r.ID)
		a.decide(owner.ID, r.ID, `[{"authority":"resource","scopes":["read","write"]}]`, 200)
	}
	slices.Sort(ids)
	page := list(owner.ID, "?q=PORT&authority=resource")
	items := page["items"].([]any)
	if len(items) != 20 {
		t.Fatal(len(items))
	}
	for i, it := range items {
		row := it.(map[string]any)
		if row["clientId"] != a.clientID || row["resourceId"] != ids[i] || row["displayName"] != "Reports" || len(row["decisions"].([]any)) != 1 {
			t.Fatal(row)
		}
	}
	tail := list(owner.ID, "?q="+a.clientID+"&after="+url.QueryEscape(page["nextAfter"].(string)))
	if tail["nextAfter"] != nil || len(tail["items"].([]any)) != 1 || tail["items"].([]any)[0].(map[string]any)["resourceId"] != ids[20] {
		t.Fatal(tail)
	}
	id := ids[20]
	a.review(owner.ID, id, 200)
	if len(list(second, "")["items"].([]any)) != 0 || len(list(owner.ID, "?authority=consumer")["items"].([]any)) != 0 {
		t.Fatal("unrelated enrollment disclosed")
	}
	a.decide(first, id, `[{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	query := "?q=" + id
	before := a.review(first, id, 200)
	publisher := list(first, query+"&authority=client")
	if len(publisher["items"].([]any)[0].(map[string]any)["decisions"].([]any)) != 2 {
		t.Fatal(publisher)
	}
	a.decide(second, id, `[{"authority":"consumer","scopes":["write"]}]`, 200)
	if !reflect.DeepEqual(publisher, list(first, query+"&authority=client")) || a.review(first, id, 200) != before {
		t.Fatal("other consumer changed publisher view")
	}
	a.decide(owner.ID, id, `[{"authority":"resource","scopes":["read"]}]`, 200)
	row := list(second, query)["items"].([]any)[0].(map[string]any)
	if len(row["decisions"].([]any)) != 1 || len(row["decisions"].([]any)[0].(map[string]any)["scopes"].([]any)) != 0 {
		t.Fatal(row)
	}
	a.decide(second, id, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	a.decide(second, id, `[{"authority":"consumer","scopes":[]}]`, 200)
	withdrawn := list(second, query)["items"].([]any)[0].(map[string]any)
	if withdrawn["withdrawnScopes"].([]any)[0] != "read" {
		t.Fatal(withdrawn)
	}
	a.review(second, id, 200)
	if !reflect.DeepEqual(withdrawn, list(second, query)["items"].([]any)[0]) {
		t.Fatal("review restored consent")
	}
	for _, bad := range []string{"?after=" + id, "?authority=other", "?authority=client&authority=resource", "?unknown=x"} {
		a.manage("GET", appRoot+first+"/api-access"+bad, "", 400)
	}
}

func TestAPIApprovalsAcrossOrganizations(t *testing.T) {
	a := newAccessFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	owner, err := a.store.CreateOrganization(ctx, op, "Resource owner")
	if err != nil {
		t.Fatal(err)
	}
	first, second := a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(owner.ID, "https://reports.example.test/v1")
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	deny := func(org, scope, kind string) {
		t.Helper()
		result, _ := a.authorization(exampleClientID, "openid "+scope, url.Values{"resource": {r.ResourceURI}, "memberid_organization": {org}})
		requireAuthorizationError(t, result, kind)
	}
	result, _ := a.scopeLogin(first, read, "none", r.ResourceURI)
	requireAuthorizationError(t, result, "consent_required")
	a.review(first, r.ID, 200) // The application owner can request the open permissions.
	a.review(second, r.ID, 200)
	a.decide(owner.ID, r.ID, `[{"authority":"client","scopes":["read"]}]`, 403)
	a.decide(owner.ID, r.ID, `[{"authority":"resource","scopes":["read"],"preauthorized":true}]`, 400)
	a.decide(owner.ID, r.ID, `[{"authority":"resource","scopes":["read"]}]`, 200)
	a.decide(first, r.ID, `[{"authority":"client","scopes":["read","write"]}]`, 400)
	a.decide(first, r.ID, `[{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	unapproved := func(org, scope string) {
		t.Helper()
		result, _ := a.scopeLogin(org, scope, "none", r.ResourceURI)
		requireAuthorizationError(t, result, "consent_required")
	}
	unapproved(second, read)
	deny(first, write, "invalid_scope")
	a.decide(second, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	// Expansion must not discard read or silently approve write.
	pending, proof := a.apiCode(a.otherMember, read, r.ResourceURI)
	stale := a.review(first, r.ID, 200)
	a.decide(owner.ID, r.ID, `[{"authority":"resource","scopes":["read","write"]}]`, 200)
	a.manage("PUT", "/api/v1/organizations/"+first+"/api-access/"+exampleClientID+"/"+r.ID, `{"expectedReview":"`+stale+`","decisions":[{"authority":"client","scopes":["read"]}]}`, 409)
	unapproved(first, write)
	a.review(second, r.ID, 200)
	a.decide(first, r.ID, `[{"authority":"client","scopes":["read","write"]}]`, 200)
	unapproved(first, write)
	unapproved(second, write)
	a.decide(first, r.ID, `[{"authority":"consumer","scopes":["read","write"]}]`, 200)
	a.status(a.exchange(exampleClientID, pending, proof), 200)
	// Explicit withdrawal blocks write even in Member consent mode.
	a.decide(second, r.ID, `[{"authority":"consumer","scopes":["read","write"]}]`, 200)
	a.decide(second, r.ID, `[{"authority":"consumer","scopes":["read"],"preauthorized":true}]`, 200)
	deny(second, write, "invalid_scope")
	deny(second, read+" unknown", "invalid_scope")
	// A generic launch must also check the selected organization's narrower set.
	response, _ := a.authorization(exampleClientID, "openid "+write, url.Values{"resource": {r.ResourceURI}})
	page := a.call(a.browser, "GET", response.header.Get("Location"), nil, nil)
	a.status(page, 200)
	next := a.submit(page.body, "choose-organization", url.Values{"organization": {second}})
	if next.status == 303 || strings.Contains(next.body, `name="member"`) {
		t.Fatal("unapproved scope survived organization selection")
	}

	code, verifier := a.apiCode(a.otherMember, read, r.ResourceURI)
	expanded := a.call(browserClient(), "POST", "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {callback}, "scope": {write}}, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(exampleClientID+":"+a.secret))})
	a.status(expanded, 400)
	if jsonObject(t, expanded)["error"] != "invalid_scope" {
		t.Fatal("expected invalid_scope for code expansion")
	}
	token := a.exchange(exampleClientID, code, verifier)
	a.status(token, 200)
	tokens := jsonObject(t, token)
	claims := a.signedClaims(tokens["access_token"].(string))
	if claims["scope"] != "read" || claims["org_id"] != second || claims["sub"] != a.otherMember.ID || !slices.Equal(claims["aud"].([]any), []any{r.ID}) || claims["authentication"] != nil || claims["amr"] != nil {
		t.Fatal("wrong API identity, permission or audience")
	}
	active := func() bool {
		res := a.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {tokens["access_token"].(string)}}, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(exampleClientID+":"+a.secret))})
		a.status(res, 200)
		return jsonObject(t, res)["active"] == true
	}
	if !active() {
		t.Fatal("approved token inactive")
	}
	secret := tokens["refresh_token"].(string)
	a.status(a.refresh(exampleClientID, secret, write), 400)
	ctx = a.authenticatedRenewalContext()
	inFlight, err := a.service.storage.TokenRequestByRefreshToken(ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	code, verifier = a.apiCode(a.otherMember, read, r.ResourceURI)
	a.decide(second, r.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	a.requireAPIGrantRevoked(tokens["access_token"].(string))
	if active() {
		t.Fatal("token active after consumer withdrawal")
	}
	if _, _, _, err = a.service.storage.CreateAccessAndRefreshTokens(ctx, inFlight, secret); err == nil {
		t.Fatal("renewal succeeded after withdrawal")
	}
	a.invalidRefresh(exampleClientID, secret)
	a.decide(second, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	a.status(a.exchange(exampleClientID, code, verifier), 400)
	a.invalidRefresh(exampleClientID, secret)

	code, verifier = a.apiCode(a.member, read+" "+write, r.ResourceURI)
	token = a.exchange(exampleClientID, code, verifier)
	a.status(token, 200)
	secret = jsonObject(t, token)["refresh_token"].(string)
	renewed := a.refresh(exampleClientID, secret, read)
	a.status(renewed, 200)
	secret = jsonObject(t, renewed)["refresh_token"].(string)
	a.decide(first, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	a.invalidRefresh(exampleClientID, secret)
	deny(first, write, "invalid_scope")
}

func TestCompatibleClientEdits(t *testing.T) {
	a := newAccessFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	service := identity.NewManagementService(a.store, nil, nil, 0)
	org := a.member.OrganizationID
	r := a.register(org, "https://reports.example.test")
	a.decide(org, r.ID, `[{"authority":"resource","scopes":["read"]},{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	a.decide(a.otherMember.OrganizationID, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	page, proof := a.loginPage(exampleClientID, "openid")
	signIn := a.exchange(exampleClientID, a.complete(page, a.member.ID), proof)
	a.status(signIn, 200)
	issue := func(m identity.Member) map[string]any {
		t.Helper()
		code, verifier := a.apiCode(m, r.ScopeToken("read"), r.ResourceURI)
		res := a.exchange(exampleClientID, code, verifier)
		a.status(res, 200)
		return jsonObject(t, res)
	}
	first, second := issue(a.member), issue(a.otherMember)
	code, verifier := a.apiCode(a.member, r.ScopeToken("read"), r.ResourceURI)
	page, proof = a.loginPage(exampleClientID, "openid")
	reg, err := a.store.OIDCClient(ctx, exampleClientID)
	if err != nil {
		t.Fatal(err)
	}
	change := identity.OIDCApplicationChange{ExpectedRevision: reg.Revision, DisplayName: "Reporting",
		RedirectURIs: reg.Client.RedirectURIs, PostLogoutRedirectURIs: reg.Client.PostLogoutRedirectURIs, Refresh: reg.Client.Refresh}
	save := func() (identity.OIDCApplication, error) {
		return service.UpdateOIDCApplication(ctx, op, org, exampleClientID, change, identity.OIDCURLPolicy{AllowLoopbackHTTPRegistration: true, AllowLoopbackHTTPForOtherURLs: true})
	}
	updated, err := save()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := save(); err != identity.ErrConflict {
		t.Fatal("stale edit", err)
	}
	change.ExpectedRevision = updated.Revision
	updated, err = save()
	if err != nil {
		t.Fatal(err)
	}
	replacement := config.RandomSecret()
	if _, err := service.RotateOIDCApplicationSecret(ctx, op, org, exampleClientID, updated.Revision, config.SecretHash(replacement)); err != nil {
		t.Fatal(err)
	}
	a.status(a.exchange(exampleClientID, code, verifier), 401)
	a.secret = replacement
	a.status(a.exchange(exampleClientID, code, verifier), 200)
	a.status(a.exchange(exampleClientID, a.complete(page, a.member.ID), proof), 200)
	issue(a.otherMember)

	a.shareExampleApplication(false)
	a.requireAPIGrantRevoked(second["access_token"].(string))
	renewed := a.refresh(exampleClientID, first["refresh_token"].(string), "")
	a.status(renewed, 200)
	a.status(a.userinfo(jsonObject(t, signIn)["access_token"].(string)), 200)
	a.shareExampleApplication(true)
	a.invalidRefresh(exampleClientID, second["refresh_token"].(string))
	issue(a.member)

	// Re-adding a removed destination cannot redeem an earlier code.
	code, verifier = a.apiCode(a.member, r.ScopeToken("read"), r.ResourceURI)
	for _, uri := range []string{"https://other.example.test/callback", callback} {
		current, err := a.store.OIDCClient(ctx, exampleClientID)
		if err != nil {
			t.Fatal(err)
		}
		change.ExpectedRevision, change.RedirectURIs = current.Revision, []string{uri}
		if _, err := save(); err != nil {
			t.Fatal(err)
		}
	}
	a.status(a.exchange(exampleClientID, code, verifier), 400)
	a.status(a.refresh(exampleClientID, jsonObject(t, renewed)["refresh_token"].(string), ""), 200)
}

func TestAPIApprovalConsentAndDisable(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	r := a.register(org, "https://reports.example.test")
	a.updateClient(exampleClientID, func(c *config.Client) { c.Preauthorized = true })
	a.decide(org, r.ID, `[{"authority":"resource","scopes":["read"]},{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	read := r.ScopeToken("read")
	code, verifier := a.apiCode(a.member, read, r.ResourceURI)
	initial := a.exchange(exampleClientID, code, verifier)
	a.status(initial, 200)
	refresh := jsonObject(t, initial)["refresh_token"].(string)
	session, id := a.grantTarget(refresh)
	page := a.signIns()
	a.status(page, 200)
	if !strings.Contains(page.body, r.ResourceURI) || !strings.Contains(page.body, read) {
		t.Fatal("grant does not identify recipient and permission")
	}
	a.status(a.revokeFromPage(page, session, id), 200)
	a.invalidRefresh(exampleClientID, refresh)
	silent := func(scope string) (reply, string) {
		result, proof := a.authorization(exampleClientID, scope, url.Values{"resource": {r.ResourceURI}, "memberid_organization": {org}, "prompt": {"none"}})
		for i := 0; i < 4 && (result.status == 302 || result.status == 303) && !strings.HasPrefix(result.header.Get("Location"), callback); i++ {
			result = a.call(a.browser, "GET", result.header.Get("Location"), nil, nil)
		}
		return result, proof
	}
	requireConsent := func(scope string) {
		t.Helper()
		result, _ := silent(scope)
		requireAuthorizationError(t, result, "consent_required")
	}
	// An ended grant leaves the personal decision intact.
	remembered, _ := silent("openid offline_access " + read)
	consentedCode(t, remembered)
	a.withdrawPersonal(read)
	requireConsent("openid " + read)
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read"],"preauthorized":true}]`, 200)
	requireConsent("openid offline_access " + read)
	silentCode := func() (string, string) {
		t.Helper()
		result, proof := silent("openid " + read)
		uri, err := url.Parse(result.header.Get("Location"))
		if err != nil || uri.Query().Get("code") == "" {
			t.Fatal("missing preauthorized code", err)
		}
		return uri.Query().Get("code"), proof
	}
	online, challenge := silentCode()
	tokens := a.exchange(exampleClientID, online, challenge)
	a.status(tokens, 200)
	online, challenge = silentCode()
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	claims := a.signedClaims(jsonObject(t, tokens)["access_token"].(string))
	if _, err := a.service.storage.accessGrant(t.Context(), claims["jti"].(string), claims["sub"].(string)); err == nil {
		t.Fatal("withdrawn consent still accepted online")
	}
	requireConsent("openid " + read)
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read"],"preauthorized":true}]`, 200)
	a.status(a.exchange(exampleClientID, online, challenge), 400)
	// Removing the waiver leaves a separate personal decision intact.
	code, verifier = a.apiCode(a.member, read, r.ResourceURI)
	issued := a.exchange(exampleClientID, code, verifier)
	a.status(issued, 200)
	issuedTokens := jsonObject(t, issued)
	secret := issuedTokens["refresh_token"].(string)
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	renewed := a.refresh(exampleClientID, secret, "")
	a.status(renewed, 200)
	secret = jsonObject(t, renewed)["refresh_token"].(string)
	r = a.enableAPI(r, false)
	a.invalidRefresh(exampleClientID, secret)
	a.enableAPI(r, true)
	a.status(a.refresh(exampleClientID, secret, ""), 200)
}
