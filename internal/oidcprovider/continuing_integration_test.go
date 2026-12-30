//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (f *assistantFixture) registerSigner(path string) *testServiceKey {
	f.t.Helper()
	key := makeServiceKey(f.t)
	state := f.manage("GET", path, "", 200)
	result := f.manage("POST", path, fmt.Sprintf(`{"expectedReview":%q,"operation":"register","publicKey":%q}`, state["review"], key.public), 200)
	key.id = result["keys"].([]any)[0].(map[string]any)["id"].(string)
	return &key
}

func (f *assistantFixture) continuingPolicy(c serviceCaller, api identity.APIResource) string {
	f.t.Helper()
	path := appRoot + c.OrganizationID + "/continuing-delegations"
	proposal := fmt.Sprintf(`{"clientId":%q,"use":%q,"resourceId":%q,"permissions":["read","write"],"presentations":["browser","backend"],"maxDays":0`, c.ClientID, c.Use, api.ID)
	if c.BindingID != "" {
		proposal += fmt.Sprintf(`,"bindingId":%q`, c.BindingID)
	}
	item := f.manage("POST", path, proposal+"}", 200)
	id := item["id"].(string)
	if item["active"] != false {
		f.t.Fatal("proposal implicitly approved")
	}
	approved := f.manage("PUT", path+"/"+id, `{"operation":"approve","expectedRevision":1}`, 200)
	if approved["active"] != true {
		f.t.Fatal("inactive approved policy")
	}
	return id
}

func (f *fixture) continuingForm(policy, permission, use, action string) url.Values {
	f.t.Helper()
	page := f.call(f.browser, "GET", permissionsPath+"?memberId="+f.member.ID+"&policyId="+policy, nil, nil)
	f.status(page, 200)
	label := "Interactive browser use"
	if use == "backend" {
		label = "Unattended backend use"
	}
	for _, row := range strings.Split(page.body, "</li>") {
		if strings.Contains(row, "<strong>"+permission+"</strong>") && strings.Contains(row, label) && strings.Contains(row, `name="decision" value="`+action+`"`) {
			return url.Values{"memberId": {f.member.ID}, "policyId": {policy}, "csrf": {hidden(f.t, page.body, "csrf")}, "review": {hidden(f.t, row, "review")}, "decision": {action}}
		}
	}
	f.t.Fatal("missing continuing decision", permission, use, action)
	return nil
}

func (f *fixture) consentContinuing(policy, permission, use, action string) {
	f.t.Helper()
	form := f.continuingForm(policy, permission, use, action)
	f.status(f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": f.server.URL}), 303)
}

func (c serviceCaller) continuingRequest(policy, member, resource, permission, use string, changes map[string]any) url.Values {
	c.t.Helper()
	options := new(jose.SignerOptions).WithType("memberid-delegation+jwt").WithHeader("kid", c.key.id)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: c.key.private}, options)
	if err != nil {
		c.t.Fatal(err)
	}
	now := c.service.now().Unix()
	scope := resource + "/" + permission
	claims := map[string]any{"iss": c.ClientID, "sub": member, "aud": c.server.URL, "jti": newID(), "iat": now, "nbf": now, "exp": now + 60, "policyId": policy, "resource": resource, "scope": scope, "presentation": use}
	for k, v := range changes {
		claims[k] = v
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		c.t.Fatal(err)
	}
	return url.Values{"grant_type": {continuingGrantType}, "assertion": {raw}, "resource": {resource}, "scope": {scope}}
}

func (f *fixture) redeemContinuing(form url.Values, want string) string {
	f.t.Helper()
	r := f.call(browserClient(), "POST", "/oauth/token", form, nil)
	result := jsonObject(f.t, r)
	if r.header.Get("Cache-Control") != "no-store" || result["id_token"] != nil || result["refresh_token"] != nil {
		f.t.Fatal("incorrect grant response")
	}
	if want != "" {
		if result["error"] != want || result["access_token"] != nil {
			f.t.Fatalf("wanted %s, got HTTP %d error %v", want, r.status, result["error"])
		}
		return ""
	}
	if r.status != 200 || result["token_type"] != "Bearer" || result["scope"] != form.Get("scope") {
		f.t.Fatalf("grant failed HTTP %d error %v", r.status, result["error"])
	}
	f.checkRemainingLifetime(result, 300)
	return result["access_token"].(string)
}

func newContinuingFixture(t *testing.T) (*assistantFixture, string) {
	t.Helper()
	f := newAssistantFixture(t)
	f.host.key = f.registerSigner(appRoot + f.host.OrganizationID + "/oidc-applications/" + f.host.ClientID + "/service-keys")
	return f, f.continuingPolicy(f.host, f.target)
}

func TestContinuingGrant(t *testing.T) {
	f, policy := newContinuingFixture(t)
	request := func(permission, use string) url.Values {
		return f.host.continuingRequest(policy, f.member.ID, f.target.ResourceURI, permission, use, nil)
	}
	denied := request("write", "browser")
	f.redeemContinuing(denied, "invalid_grant")
	f.consentContinuing(policy, "write", "browser", "approve")
	f.redeemContinuing(denied, "invalid_grant")
	f.redeemContinuing(request("read", "browser"), "invalid_grant")
	f.redeemContinuing(request("write", "backend"), "invalid_grant")
	form := request("write", "browser")
	token := f.redeemContinuing(form, "")
	f.redeemContinuing(form, "invalid_grant")
	c, err := verifyAPIProfile(token, f.server.URL, f.service.configuration.JWKS(), f.target, f.service.now(), true)
	if err != nil || c.Subject != f.member.ID || c.Actor.Subject != f.account || c.Service.Subject != f.account || c.Service.BindingID != f.host.BindingID || c.OriginalClientID != "" || c.ClientID != f.host.ClientID || c.Scope != "write" || c.Presentation != "browser" || c.TokenUse != continuingUse {
		t.Fatal("incorrect token", err)
	}
	info := f.introspect(f.verifier, token, 200, true)
	if info["active"] != true || info["presentation"] != "browser" || info["original_client_id"] != nil || info["auth_time"] != nil || info["scope"] != "write" {
		t.Fatal("incorrect API introspection")
	}
	f.consentContinuing(policy, "read", "browser", "approve")
	read := f.redeemContinuing(request("read", "browser"), "")
	stale := request("read", "browser")
	f.consentContinuing(policy, "read", "browser", "withdraw")
	f.host.inspect(read, false)
	f.consentContinuing(policy, "read", "browser", "approve")
	f.host.inspect(read, false)
	f.redeemContinuing(stale, "invalid_grant")
	f.host.inspect(token, true)
	f.consentContinuing(policy, "write", "backend", "approve")
	job := f.redeemContinuing(request("write", "backend"), "")
	f.consentContinuing(policy, "write", "browser", "withdraw")
	f.host.inspect(token, false)
	f.host.inspect(job, true)
	f.redeemContinuing(request("write", "browser"), "invalid_grant")
	f.trustAssistant(f.account, false)
	f.host.inspect(job, false)
	f.redeemContinuing(request("write", "backend"), "invalid_grant")
}

func TestContinuingAssertions(t *testing.T) {
	f, policy := newContinuingFixture(t)
	f.consentContinuing(policy, "read", "backend", "approve")
	request := func(changes map[string]any) url.Values {
		return f.host.continuingRequest(policy, f.member.ID, f.target.ResourceURI, "read", "backend", changes)
	}
	now := time.Now().Unix()
	duplicate := request(nil)
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(duplicate.Get("assertion"), ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	options := new(jose.SignerOptions).WithType("memberid-delegation+jwt").WithHeader("kid", f.host.key.id)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: f.host.key.private}, options)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(append([]byte(`{"presentation":"backend",`), payload[1:]...))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	duplicate.Set("assertion", raw)
	f.redeemContinuing(duplicate, "invalid_grant")
	for _, changes := range []map[string]any{
		{"iss": newID()}, {"sub": newID()}, {"sub": f.otherMember.ID}, {"policyId": f.policy}, {"aud": f.server.URL + "/oauth/token"},
		{"aud": []string{f.server.URL}}, {"iat": now - 5, "nbf": now - 5, "exp": now}, {"exp": now + 120}, {"nbf": now + 30}, {"iat": 1.75}, {"jti": ""},
		{"act": map[string]string{"sub": f.account}}, {"service": f.account}, {"cnf": map[string]string{}}, {"presentation": "browser"},
	} {
		f.redeemContinuing(request(changes), "invalid_grant")
	}
	mixed := request(nil)
	mixed.Set("assertion", f.host.key.assertion(t, f.host.ClientID, f.server.URL, nil, false))
	f.redeemContinuing(mixed, "invalid_grant")
	for _, field := range []string{"client_id", "client_secret", "client_assertion", "memberid_binding", "scope", "assertion", "subject_token"} {
		form := request(nil)
		form.Add(field, "")
		f.redeemContinuing(form, "invalid_request")
	}
	if r := f.call(browserClient(), "POST", "/oauth/token", request(nil), map[string]string{"Authorization": basicCredential(f.host.ClientID, f.host.secret)}); r.status != 400 || jsonObject(t, r)["error"] != "invalid_request" {
		t.Fatal("accepted mixed credentials")
	}
	form := request(nil)
	form.Set("resource", f.source.ResourceURI)
	f.redeemContinuing(form, "invalid_target")
	form.Set("resource", f.target.ResourceURI)
	f.redeemContinuing(form, "invalid_grant")
	form = request(nil)
	form.Set("scope", f.target.ResourceURI+"/write")
	f.redeemContinuing(form, "invalid_scope")
	f.redeemContinuing(f.host.continuingRequest(policy, f.member.ID, f.source.ResourceURI, "read", "backend", nil), "invalid_target")
	f.redeemContinuing(f.host.continuingRequest(policy, f.member.ID, f.target.ResourceURI, "read "+f.target.ResourceURI+"/read", "backend", nil), "invalid_scope")
	token := f.redeemContinuing(request(nil), "")
	f.host.exchangeService(f.policy, token, f.target, 400)
	f.host.post("revoke", url.Values{"token": {token}}, 200)
	f.host.inspect(token, false)
	live := f.redeemContinuing(request(nil), "")
	eventSQL(t, f.fixture, "ALTER TABLE continuing_grants RENAME TO unavailable")
	if info := f.introspect(f.verifier, live, 500, false); info["error"] != "server_error" {
		t.Fatal("incomplete check returned a decision")
	}
	f.redeemContinuing(request(nil), "server_error")
	eventSQL(t, f.fixture, "ALTER TABLE unavailable RENAME TO continuing_grants")
	f.host.inspect(live, true)
}

func TestContinuingReplicasAndRotation(t *testing.T) {
	f, policy := newContinuingFixture(t)
	f.consentContinuing(policy, "read", "backend", "approve")
	keyPath := appRoot + f.host.OrganizationID + "/oidc-applications/" + f.host.ClientID + "/service-keys"
	change := func(body string) map[string]any {
		return f.manage("POST", keyPath, fmt.Sprintf(`{"expectedReview":%q,`, f.manage("GET", keyPath, "", 200)["review"])+body+"}", 200)
	}
	second := f.host
	next := makeServiceKey(t)
	keys := change(fmt.Sprintf(`"operation":"stage","overlapMinutes":10,"publicKey":%q`, next.public))["keys"].([]any)
	next.id = keys[len(keys)-1].(map[string]any)["id"].(string)
	second.key = &next
	request := func(c serviceCaller, jti string) url.Values {
		return c.continuingRequest(policy, f.member.ID, f.target.ResourceURI, "read", "backend", map[string]any{"jti": jti})
	}
	old := f.redeemContinuing(request(f.host, newID()), "")
	other, err := New(f.service.configuration, f.store, f.service.phone, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	replica := httptest.NewServer(other)
	defer replica.Close()
	id := newID()
	results := make(chan reply, 2)
	for endpoint, caller := range map[string]serviceCaller{replica.URL: second, f.server.URL: f.host} {
		data := request(caller, id)
		go func() { results <- f.call(browserClient(), "POST", endpoint+"/oauth/token", data, nil) }()
	}
	a, b := <-results, <-results
	if a.status != 200 {
		a, b = b, a
	}
	if a.status != 200 || b.status != 400 || jsonObject(t, b)["error"] != "invalid_grant" {
		t.Fatal("replay across replicas", a.status, b.status)
	}
	change(fmt.Sprintf(`"operation":"retire","keyId":%q`, f.host.key.id))
	f.redeemContinuing(request(f.host, newID()), "invalid_grant")
	second.inspect(old, true)
	current := f.redeemContinuing(request(second, newID()), "")
	change(fmt.Sprintf(`"operation":"compromise","keyId":%q`, f.host.key.id))
	second.inspect(old, false)
	second.inspect(current, true)
	activity := f.manage("GET", appRoot+f.host.OrganizationID+"/service-activity/"+f.account, "", 200)["recent"].([]any)
	if len(activity) != 3 {
		t.Fatal("unexpected service activity")
	}
	for _, v := range activity {
		item := v.(map[string]any)
		if item["memberId"] != f.member.ID || item["clientId"] != f.host.ClientID || item["bindingId"] != f.host.BindingID || item["policyId"] != policy || item["presentation"] != "backend" || item["keyId"] == nil || len(item["decisionIds"].([]any)) != 1 || item["sourceId"] != nil {
			t.Fatal("incomplete attribution")
		}
	}
}

func TestContinuingSecondaryDeparture(t *testing.T) {
	ctx := t.Context()
	f, policy := newContinuingFixture(t)
	org := f.member.OrganizationID
	provider, apps := enableDingTalk(t, f.fixture, true)
	app, err := apps.Inspect(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "dingtalk", app.ProviderID, "example-union")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(ctx, identity.OperatorPrincipal(), org, f.member.ID, factor.ID); err != nil {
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
	f.consentContinuing(policy, "read", "backend", "approve")
	request := func() url.Values {
		return f.host.continuingRequest(policy, f.member.ID, f.target.ResourceURI, "read", "backend", nil)
	}
	token := f.redeemContinuing(request(), "")
	provider.directoryError = dingtalk.ErrNotMember
	result, err := f.directory.Reconcile(ctx, org)
	if err != nil || result.Departed != 1 {
		t.Fatal("secondary departure", result, err)
	}
	f.host.inspect(token, true)
	f.redeemContinuing(request(), "")
}

func TestContinuingMemberIsolation(t *testing.T) {
	f, policy := newContinuingFixture(t)
	org := f.member.OrganizationID
	op := identity.OperatorPrincipal()
	second := *f.fixture
	second.browser = browserClient()
	var err error
	second.member, err = f.store.CreateMember(t.Context(), op, org, "Colleague")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(t.Context(), "phone", "", "+8619900000002")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.BindFactor(t.Context(), op, org, second.member.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	page, proof := second.loginPage(exampleClientID, "openid")
	page = second.submit(page.body, "send", url.Values{"phone": {"19900000002"}})
	page = second.submit(page.body, "verify", url.Values{"code": {f.sender.latest()}})
	second.status(second.exchange(exampleClientID, second.complete(page, second.member.ID), proof), 200)
	request := func(member, permission string) url.Values {
		return f.host.continuingRequest(policy, member, f.target.ResourceURI, permission, "backend", nil)
	}
	form := f.continuingForm(policy, "read", "backend", "approve")
	f.status(f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": "https://untrusted.example.test"}), 403)
	form.Set("memberId", second.member.ID)
	f.status(f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": f.server.URL}), 401)
	f.consentContinuing(policy, "read", "backend", "approve")
	second.consentContinuing(policy, "write", "backend", "approve")
	one := f.redeemContinuing(request(f.member.ID, "read"), "")
	two := f.redeemContinuing(request(second.member.ID, "write"), "")
	f.redeemContinuing(request(f.member.ID, "write"), "invalid_grant")
	f.redeemContinuing(request(second.member.ID, "read"), "invalid_grant")
	second.consentContinuing(policy, "write", "backend", "withdraw")
	second.consentContinuing(policy, "read", "backend", "approve")
	other := f.redeemContinuing(request(second.member.ID, "read"), "")
	f.host.inspect(two, false)
	f.host.inspect(one, true)
	review := f.reviewAccountLogout("Example Team")
	f.status(f.logoutConfirmation(review, "confirm"), 302)
	f.status(f.signIns(), 401)
	f.restartWithSigningKeyRollover()
	job := f.redeemContinuing(request(f.member.ID, "read"), "")
	f.host.inspect(job, true)
	for _, block := range []bool{true, false} {
		if _, err := f.store.SetManualBlock(t.Context(), op, org, second.member.ID, block); err != nil {
			t.Fatal(err)
		}
		f.host.inspect(other, false)
		f.host.inspect(job, true)
		f.redeemContinuing(request(second.member.ID, "read"), "invalid_grant")
	}
}

func TestContinuingRecovery(t *testing.T) {
	f, policy := newContinuingFixture(t)
	f.consentContinuing(policy, "read", "backend", "approve")
	issue := func() string {
		return f.redeemContinuing(f.host.continuingRequest(policy, f.member.ID, f.target.ResourceURI, "read", "backend", nil), "")
	}
	first := issue()
	f.host.post("revoke", url.Values{"token": {first}}, 200)
	verifyRestoredTokens(t, f.fixture, f.target, first, issue())
}

func TestContinuingLimits(t *testing.T) {
	f, policy := newContinuingFixture(t)
	f.consentContinuing(policy, "read", "backend", "approve")
	f.consentContinuing(policy, "write", "backend", "approve")
	request := func(p string) url.Values {
		return f.host.continuingRequest(policy, f.member.ID, f.target.ResourceURI, p, "backend", nil)
	}
	read := f.redeemContinuing(request("read"), "")
	write := f.redeemContinuing(request("write"), "")
	path := appRoot + f.member.OrganizationID + "/continuing-delegations/" + policy
	f.manage("PUT", path, `{"operation":"narrow","permissions":["write"],"expectedRevision":2,"maxDays":1}`, 200)
	f.manage("PUT", path, `{"operation":"narrow","permissions":["read","write"],"expectedRevision":3}`, 400)
	f.manage("PUT", path, `{"operation":"narrow","maxDays":2,"expectedRevision":3}`, 400)
	f.host.inspect(read, false)
	f.host.inspect(write, true)
	f.redeemContinuing(request("read"), "invalid_scope")
	var end time.Time
	err := f.store.Database().QueryRow(t.Context(), `SELECT granted_at+interval '24 hours' FROM continuing_grants g
 JOIN oauth_api_scope_identities s ON s.id=g.scope_id WHERE policy_id=$1 AND name='write'`, policy).Scan(&end)
	if err != nil {
		t.Fatal(err)
	}
	f.service.now = func() time.Time { return end.Add(-17 * time.Second) }
	short := f.redeemContinuing(request("write"), "")
	if int64(f.signedClaims(short)["exp"].(float64)) != end.Unix() {
		t.Fatal("extended organization limit")
	}
	f.service.now = func() time.Time { return end }
	f.redeemContinuing(request("write"), "invalid_grant")
}

func TestContinuingWithdrawalRace(t *testing.T) {
	f, policy := newContinuingFixture(t)
	f.consentContinuing(policy, "read", "backend", "approve")
	form := f.continuingForm(policy, "read", "backend", "withdraw")
	assertion := f.host.continuingRequest(policy, f.member.ID, f.target.ResourceURI, "read", "backend", nil)
	tx, err := f.store.Database().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err = tx.Exec(t.Context(), "SELECT pg_advisory_xact_lock(782348913)"); err != nil {
		t.Fatal(err)
	}
	wait := func(mode string) {
		limit := time.Now().Add(8 * time.Second)
		for time.Now().Before(limit) {
			var waiting bool
			if err := tx.QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND locktype='advisory' AND objid=782348913 AND NOT granted AND mode=$1)`, mode).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("request not serialized", mode)
	}
	changed, issued := make(chan reply, 1), make(chan reply, 1)
	go func() {
		changed <- f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": f.server.URL})
	}()
	wait("ExclusiveLock")
	go func() { issued <- f.call(browserClient(), "POST", "/oauth/token", assertion, nil) }()
	wait("ShareLock")
	if err = tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.status(<-changed, 303)
	if jsonObject(t, <-issued)["error"] != "invalid_grant" {
		t.Fatal("issued through concurrent withdrawal")
	}
}

func TestContinuingApprovals(t *testing.T) {
	f := newAssistantFixture(t)
	org, owner := f.member.OrganizationID, f.otherMember.OrganizationID
	target := f.register(owner, "https://shared.example.test")
	f.host.key = f.registerSigner(appRoot + org + "/oidc-applications/" + f.host.ClientID + "/service-keys")
	discovery := func(want bool) {
		r := f.call(browserClient(), "GET", "/.well-known/openid-configuration", nil, nil)
		if r.status != 200 || strings.Contains(r.body, continuingGrantType) != want {
			t.Fatal("incorrect grant advertisement")
		}
	}
	discovery(false)
	path := appRoot + org + "/continuing-delegations"
	proposal := fmt.Sprintf(`{"clientId":%q,"use":"host","bindingId":%q,"resourceId":%q,"permissions":["read","write"],"presentations":["backend"],"maxDays":0}`, f.host.ClientID, f.host.BindingID, target.ID)
	id := f.manage("POST", path, proposal, 200)["id"].(string)
	if f.manage("PUT", path+"/"+id, `{"operation":"approve","expectedRevision":1}`, 200)["active"] != false {
		t.Fatal("missing API owner approval")
	}
	discovery(false)
	f.status(f.call(f.browser, "GET", permissionsPath+"?memberId="+f.member.ID+"&policyId="+id, nil, nil), 404)
	f.manage("PUT", path+"/"+id, `{"operation":"approve","expectedRevision":2}`, 409)
	f.manage("PUT", appRoot+owner+"/continuing-delegations/"+id, `{"operation":"approve","expectedRevision":2}`, 200)
	discovery(true)
	f.consentContinuing(id, "read", "backend", "approve")
	f.consentContinuing(id, "write", "backend", "approve")
	request := func(name string) url.Values {
		return f.host.continuingRequest(id, f.member.ID, target.ResourceURI, name, "backend", nil)
	}
	read := f.redeemContinuing(request("read"), "")
	write := f.redeemContinuing(request("write"), "")
	both := request("write " + target.ResourceURI + "/read")
	both.Set("scope", target.ResourceURI+"/read "+target.ResourceURI+"/write")
	f.redeemContinuing(both, "")
	resource := appRoot + owner + "/api-resources/" + target.ID
	for i, mode := range []string{"application", "delegated"} {
		f.manage("PATCH", resource, fmt.Sprintf(`{"expectedRevision":%d,"displayName":"Reports","scopes":[{"name":"read","mode":%q,"description":"Read totals"},{"name":"write","mode":"delegated","description":"Update reports"}]}`, i+1, mode), 200)
		f.host.inspect(read, false)
		f.host.inspect(write, true)
		f.redeemContinuing(request("read"), "invalid_scope")
	}
	f.manage("PUT", path+"/"+id, `{"operation":"withdraw","expectedRevision":4}`, 200)
	discovery(false)
	f.host.inspect(write, false)
}

func TestContinuingPaths(t *testing.T) {
	f, policy := newContinuingFixture(t)
	org := f.host.OrganizationID
	other, binding := f.assistant("Second assistant")
	second := f.host
	second.BindingID = binding
	secondPolicy := f.continuingPolicy(second, f.target)
	direct := f.host
	direct.BindingID, direct.Use = "", "application"
	access := serviceAccessPath(org, direct.ClientID, "")
	review := f.manage("GET", access, "", 200)
	app := f.manage("PUT", access, fmt.Sprintf(`{"enabled":true,"expectedReview":%q}`, review["review"]), 200)["applicationIdentityId"].(string)
	directPolicy := f.continuingPolicy(direct, f.source)
	item := appRoot + org + "/service-accounts/" + other
	state := f.manage("GET", item, "", 200)
	client := f.manage("PATCH", item, fmt.Sprintf(`{"expectedRevision":%v,"clientAction":"register"}`, state["revision"]), 200)["clientId"].(string)
	account := serviceCaller{f.fixture, identity.ServicePath{OrganizationID: org, ClientID: client, Use: "account"}, f.registerSigner(item + "/service-keys"), ""}
	accountPolicy := f.continuingPolicy(account, f.target)
	request := func(c serviceCaller, id string, api identity.APIResource) url.Values {
		return c.continuingRequest(id, f.member.ID, api.ResourceURI, "read", "backend", nil)
	}
	f.consentContinuing(policy, "read", "backend", "approve")
	f.redeemContinuing(request(second, secondPolicy, f.target), "invalid_grant")
	f.redeemContinuing(request(account, policy, f.target), "invalid_grant")
	f.redeemContinuing(request(second, accountPolicy, f.target), "invalid_grant")
	for _, id := range []string{secondPolicy, directPolicy, accountPolicy} {
		f.consentContinuing(id, "read", "backend", "approve")
	}
	for _, test := range []struct {
		caller serviceCaller
		policy string
		api    identity.APIResource
		actor  string
	}{
		{f.host, policy, f.target, f.account}, {second, secondPolicy, f.target, other}, {direct, directPolicy, f.source, app}, {account, accountPolicy, f.target, other},
	} {
		token := f.redeemContinuing(request(test.caller, test.policy, test.api), "")
		c, err := verifyAPIProfile(token, f.server.URL, f.service.configuration.JWKS(), test.api, time.Now(), true)
		if err != nil || c.Actor.Subject != test.actor || c.Service.BindingID != test.caller.BindingID || c.ClientID != test.caller.ClientID {
			t.Fatal("path substitution", err)
		}
		test.caller.inspect(token, true)
	}
	f.consentContinuing(secondPolicy, "read", "backend", "withdraw")
	f.redeemContinuing(request(second, secondPolicy, f.target), "invalid_grant")
	f.redeemContinuing(request(f.host, policy, f.target), "")
	f.redeemContinuing(request(account, accountPolicy, f.target), "")
	f.redeemContinuing(request(direct, directPolicy, f.source), "")
}
