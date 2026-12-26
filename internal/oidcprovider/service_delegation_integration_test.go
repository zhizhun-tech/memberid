//go:build integration

package oidcprovider

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Use ordinary management requests from a platform administrator, with
// explicit decisions even when several approval roles share an organization.
type assistantFixture struct {
	*accessFixture
	source, target            identity.APIResource
	host                      serviceCaller
	account, policy, verifier string
}

func newAssistantFixture(t *testing.T) *assistantFixture {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	source := a.approvedReadAPI()
	target := a.register(org, "https://lists.example.test")
	app := a.manage("POST", appRoot+org+"/oidc-applications", `{"displayName":"Host","clientCredentials":true,"redirectUris":[]}`, 200)
	client := app["application"].(map[string]any)["clientId"].(string)
	host := serviceCaller{a.fixture, identity.ServicePath{OrganizationID: org, ClientID: client, Use: "host"}, nil, app["clientSecret"].(string)}
	f := &assistantFixture{accessFixture: a, source: source, target: target, host: host, verifier: a.verifierFor(target, org)}
	f.account, f.host.BindingID = f.assistant("First assistant")
	f.policy = f.propose(f.host, f.account)
	return f
}

func (f *assistantFixture) assistant(name string) (string, string) {
	f.t.Helper()
	org := f.host.OrganizationID
	account := f.manage("POST", appRoot+org+"/service-accounts", fmt.Sprintf(`{"displayName":%q,"creationKey":%q}`, name, newID()), 200)["id"].(string)
	return account, f.trustAssistant(account, true)
}

func (f *assistantFixture) trustAssistant(account string, enabled bool) string {
	f.t.Helper()
	path := serviceAccessPath(f.host.OrganizationID, f.host.ClientID, account)
	r := f.manage("GET", path, "", 200)
	return f.manage("PUT", path, fmt.Sprintf(`{"enabled":%t,"expectedReview":%q}`, enabled, r["review"]), 200)["bindingId"].(string)
}

func (f *assistantFixture) propose(host serviceCaller, account string) string {
	f.t.Helper()
	path := appRoot + host.OrganizationID + "/api-delegations"
	proposal := fmt.Sprintf(`{"clientId":%q,"sourceId":%q,"sourceScope":"read","targetId":%q,"targetScopes":["read"],"serviceActor":{"clientId":%q,"use":"host","bindingId":%q}}`, exampleClientID, f.source.ID, f.target.ID, host.ClientID, host.BindingID)
	policy := f.manage("POST", path, proposal, 200)
	if policy["actorSubjectId"] != account || policy["active"] != false {
		f.t.Fatal("unknown proposal actor")
	}
	id := policy["id"].(string)
	approved := f.manage("PUT", path+"/"+id, `{"operation":"approve","expectedRevision":1}`, 200)
	if approved["active"] != true || approved["secret"] != nil {
		f.t.Fatal("unexpected service delegation credential")
	}
	return id
}

func (f *assistantFixture) acquire(policy, actor string) map[string]any {
	f.t.Helper()
	var details []string
	if policy != "" {
		details = []string{"act on my behalf", actor, f.target.ResourceURI, f.target.ScopeToken("read")}
	}
	code, proof := f.apiCodeWithPolicy(f.member, f.source.ScopeToken("read"), []string{f.source.ResourceURI}, policy, details)
	r := f.exchange(exampleClientID, code, proof)
	f.status(r, 200)
	return jsonObject(f.t, r)
}

func TestServiceDelegationOffline(t *testing.T) {
	f := newAssistantFixture(t)
	ordinary := f.acquire("", "")
	f.host.exchangeService(f.policy, ordinary["access_token"].(string), f.target, 400)
	grants := f.acquire(f.policy, f.account)
	raw, refresh := grants["access_token"].(string), grants["refresh_token"].(string)
	f.host.exchangeService(f.policy, refresh, f.target, 400)
	f.host.exchangeService(f.policy, grants["id_token"].(string), f.target, 400)
	delegated := f.host.exchangeService(f.policy, raw, f.target, 200)
	f.checkAPILifetime(delegated, f.target, 5*time.Minute)
	f.host.exchangeService(f.policy, delegated, f.target, 400)
	claims, err := verifyAPIProfile(delegated, f.server.URL, f.service.configuration.JWKS(), f.target, f.service.now(), true)
	if err != nil || claims.Subject != f.member.ID || claims.TokenUse != "delegated" || claims.Service.Subject != f.account || claims.Service.BindingID != f.host.BindingID || claims.Actor.Subject != f.source.ID || claims.OriginalClientID != exampleClientID || claims.ClientID != f.host.ClientID {
		t.Fatal("incorrect delegation", err)
	}
	if _, err := verifyAPIJWT(delegated, f.server.URL, f.service.configuration.JWKS(), f.target, f.service.now()); err == nil {
		t.Fatal("accepted as ordinary Member")
	}
	if info := f.host.inspect(delegated, true); info["scope"] != f.target.ResourceURI+"/read" || info["aud"].([]any)[0] != f.target.ID {
		t.Fatal("delegated client introspection disagrees with issuance")
	}
	original := f.target.ResourceURI
	f.target = f.enableAPI(f.target, false)
	f.host.inspect(delegated, false)
	f.host.exchangeService(f.policy, raw, f.target, 400)
	f.target = f.enableAPI(f.target, true)
	f.host.inspect(delegated, true)
	f.target = f.setURIs(f.target, []string{original + "/v2"}, 200)
	next := f.host.exchangeService(f.policy, raw, f.target, 200)
	if f.host.inspect(delegated, true)["scope"] != original+"/read" || f.host.inspect(next, true)["scope"] != f.target.ResourceURI+"/read" {
		t.Fatal("target URI change rewrote a delegated scope")
	}
	f.host.post("revoke", url.Values{"token": {delegated}}, 200)
	f.host.inspect(delegated, false)
	// Simulate browser expiry without ending this offline grant.
	session, _ := f.grantTarget(refresh)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET expires_at=now()-interval '1 minute' WHERE id=$1", session); err != nil {
		t.Fatal(err)
	}
	rotated := f.scopeRequest(apiRefreshForm(refresh), f.source.ResourceURI, "")
	f.status(rotated, 200)
	renewed := jsonObject(t, rotated)
	renewedRaw := renewed["access_token"].(string)
	if renewed["refresh_token"] == refresh {
		t.Fatal("unrotated renewal")
	}
	live := f.host.exchangeService(f.policy, renewedRaw, f.target, 200)
	info := f.introspect(f.verifier, live, 200, true)
	if info["active"] != true || info["auth_time"] != f.signedClaims(grants["id_token"].(string))["auth_time"] || info["tokenUse"] != "delegated" || info["service"].(map[string]any)["sub"] != f.account {
		t.Fatal("lost authority after renewal")
	}
	f.host.post("token", f.host.form(f.target.ResourceURI, f.target.ScopeToken("read")), 400)
	clock := f.service.now
	end := time.Unix(int64(f.signedClaims(renewedRaw)["exp"].(float64)), 0)
	f.service.now = func() time.Time { return end.Add(-17 * time.Second) }
	short := f.host.exchangeService(f.policy, renewedRaw, f.target, 200)
	if int64(f.signedClaims(short)["exp"].(float64)) != end.Unix() {
		t.Fatal("delegation outlived source")
	}
	f.service.now = func() time.Time { return end }
	f.host.exchangeService(f.policy, renewedRaw, f.target, 400)
	f.service.now = clock
	f.host.inspect(live, true)
	f.selectScope(f.member.OrganizationID, f.source, "read", nil, nil)
	f.host.inspect(live, false)
	f.host.exchangeService(f.policy, renewedRaw, f.target, 400)
}

func TestPausedServiceDelegation(t *testing.T) {
	f := newAssistantFixture(t)
	org := appRoot + f.member.OrganizationID
	app := org + "/oidc-applications/" + f.host.ClientID + "/status"
	policy := org + "/api-delegations/" + f.policy
	source := f.acquire(f.policy, f.account)["access_token"].(string)
	token := f.host.exchangeService(f.policy, source, f.target, 200)
	f.manage("PUT", app, `{"expectedRevision":1,"enabled":false}`, 200)
	f.host.exchangeService(f.policy, source, f.target, 401)
	if f.introspect(f.verifier, token, 200, false)["active"] != false {
		t.Fatal("paused service actor remained active")
	}
	if view := f.manage("GET", policy, "", 200); view["active"] != false || view["withdrawn"] != false {
		t.Fatal("delegation should be inactive and reviewable", view)
	}
	f.manage("PUT", app, `{"expectedRevision":2,"enabled":true}`, 200)
	f.host.inspect(token, true)
	f.host.exchangeService(f.policy, source, f.target, 200)
	f.manage("PUT", app, `{"expectedRevision":3,"enabled":false}`, 200)
	f.setApplicationEnabled(false, false)
	f.manage("PUT", policy, `{"operation":"withdraw","expectedRevision":2}`, 200)
	f.setApplicationEnabled(false, true)
	f.manage("PUT", app, `{"expectedRevision":4,"enabled":true}`, 200)
	f.host.inspect(token, false)
	f.host.exchangeService(f.policy, source, f.target, 400)
}

func TestServiceDelegationSeparation(t *testing.T) {
	f := newAssistantFixture(t)
	other, binding := f.assistant("Second assistant")
	c := f.host
	c.BindingID = binding
	second := f.propose(c, other)
	firstGrant := f.acquire(f.policy, f.account)
	raw := firstGrant["access_token"].(string)
	c.exchangeService(f.policy, raw, f.target, 400)
	c.exchangeService(second, raw, f.target, 400)
	x := f.host.exchangeService(f.policy, raw, f.target, 200)
	secondGrant := f.acquire(second, other)
	secondRaw := secondGrant["access_token"].(string)
	y := c.exchangeService(second, secondRaw, f.target, 200)
	for token, actor := range map[string]string{x: f.account, y: other} {
		view := f.introspect(f.verifier, token, 200, true)
		if view["sub"] != f.member.ID || view["service"].(map[string]any)["sub"] != actor {
			t.Fatal("actor substitution")
		}
		activity := f.manage("GET", appRoot+f.member.OrganizationID+"/service-activity/"+actor, "", 200)
		recent := activity["recent"].([]any)
		if len(recent) != 1 || recent[0].(map[string]any)["memberId"] != f.member.ID || recent[0].(map[string]any)["id"] != f.signedClaims(token)["jti"] {
			t.Fatal("incorrect delegated service history")
		}
		var attributed bool
		if err := f.store.Database().QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM service_tokens WHERE id=$1 AND member_id=$2 AND actor_id=$3 AND client_id=$4 AND initiating_client_id=$5 AND source_id=$6 AND resource_id=$7 AND decisions ? 'delegationRevision' AND binding_id IS NOT NULL)`,
			f.signedClaims(token)["jti"], f.member.ID, actor, c.ClientID, exampleClientID, f.source.ID, f.target.ID).Scan(&attributed); err != nil || !attributed {
			t.Fatal("actor evidence", err)
		}
	}
	f.trustAssistant(f.account, false)
	f.host.exchangeService(f.policy, raw, f.target, 400)
	f.host.inspect(x, false)
	f.trustAssistant(f.account, true)
	f.host.inspect(x, false)
	f.host.exchangeService(f.policy, raw, f.target, 400)
	c.inspect(y, true)
	c.exchangeService(second, secondRaw, f.target, 200)
	page := f.call(f.browser, "GET", "/oauth/logout", nil, nil)
	f.status(f.logoutConfirmation(page, "confirm"), 302)
	c.inspect(y, true)
	c.exchangeService(second, secondRaw, f.target, 200)
	f.status(f.refresh(exampleClientID, secondGrant["refresh_token"].(string), ""), 200)
}

func TestServiceDelegationConsent(t *testing.T) {
	f := newAssistantFixture(t)
	values := url.Values{"memberid_organization": {f.member.OrganizationID}, "memberid_delegation": {f.policy}, "resource": {f.source.ResourceURI}, "prompt": {"none"}}
	r, _ := f.authorization(exampleClientID, "openid "+f.source.ScopeToken("read"), values)
	for range 5 {
		if strings.HasPrefix(r.header.Get("Location"), callback) || r.header.Get("Location") == "" {
			break
		}
		r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	}
	u, err := url.Parse(r.header.Get("Location"))
	if err != nil || u.Query().Get("code") != "" || u.Query().Get("error") == "" {
		t.Fatal("missing explicit consent")
	}
}
