//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// The library configures allowed callers per operation. The JWT alone cannot
// decide which Member, service, binding or mapping may read an individual list.
type libraryCaller struct {
	Mode, Subject, Client, Actor, Binding, Source, Original string
}

type libraryAPI struct {
	*httptest.Server
	now    atomic.Int64
	checks atomic.Int64
}

func startLibrary(t *testing.T, f *fixture, org string, api identity.APIResource, verifier string, allowed ...libraryCaller) *libraryAPI {
	t.Helper()
	issuer := f.server.URL
	doc := jsonObject(t, f.call(browserClient(), "GET", "/.well-known/openid-configuration", nil, nil))
	if doc["issuer"] != issuer || doc["jwks_uri"] != issuer+"/.well-known/jwks.json" || doc["introspection_endpoint"] != issuer+"/oauth/introspect" {
		t.Fatal("unexpected issuer discovery")
	}
	keys := f.call(browserClient(), "GET", doc["jwks_uri"].(string), nil, nil)
	var public jose.JSONWebKeySet
	if keys.status != 200 || json.Unmarshal([]byte(keys.body), &public) != nil || len(public.Keys) == 0 {
		t.Fatal("missing verification keys")
	}
	a := new(libraryAPI)
	client := browserClient()
	client.Timeout = 2 * time.Second
	// The synthetic audience stays fixed. Only the test transport uses an
	// ephemeral loopback address. No credentials leave the fixture.
	current := func(r *http.Request, raw string, c *apiAccessClaims) bool {
		a.checks.Add(1)
		form := url.Values{"token": {raw}}
		req, err := http.NewRequestWithContext(r.Context(), "POST", issuer+"/oauth/introspect", strings.NewReader(form.Encode()))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", verifier)
		result, err := client.Do(req)
		if err != nil {
			return false
		}
		defer result.Body.Close()
		data, err := io.ReadAll(io.LimitReader(result.Body, 32769))
		if err != nil || len(data) > 32768 || result.StatusCode != 200 {
			return false
		}
		var got, want map[string]any
		expected, err := json.Marshal(apiIntrospection(c, false, 0))
		return err == nil && json.Unmarshal(data, &got) == nil && json.Unmarshal(expected, &want) == nil && reflect.DeepEqual(got, want)
	}
	a.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		now := time.Now()
		if override := a.now.Load(); override != 0 {
			now = time.Unix(override, 0)
		}
		c, err := verifyAPIProfile(raw, issuer, public, api, now, true)
		if !ok || err != nil || c.OrganizationID != org || c.Scope != "read" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		caller := libraryCaller{Mode: c.TokenUse, Subject: c.Subject, Client: c.ClientID, Original: c.OriginalClientID}
		if c.Service != nil {
			caller.Actor, caller.Binding = c.Service.Subject, c.Service.BindingID
		}
		if c.Actor != nil {
			caller.Source = c.Actor.Subject
		}
		if !slices.Contains(allowed, caller) || r.Method != "GET" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/offline" && (r.URL.Path != "/online" || !current(r, raw, c)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(caller)
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *libraryAPI) read(t *testing.T, mode, token string, want *libraryCaller) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), "GET", a.URL+"/"+mode, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := a.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if want == nil {
		if res.StatusCode != 403 {
			t.Fatalf("%s read accepted", mode)
		}
		return
	}
	var got libraryCaller
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&got) != nil || got != *want {
		t.Fatalf("%s read lost caller attribution, status %d", mode, res.StatusCode)
	}
}

func TestLibraryServicePaths(t *testing.T) {
	a := newApplicationAPI(t)
	m := a.consumer
	org := m.OrganizationID
	id := a.catalog()
	resource := appRoot + a.third.OrganizationID + "/api-resources/" + id
	data, _ := json.Marshal(a.request(a.third, "GET", resource, "", 200))
	var api identity.APIResource
	if err := json.Unmarshal(data, &api); err != nil {
		t.Fatal(err)
	}
	uri, read, publish := api.ResourceURI, api.ScopeToken("read"), api.ScopeToken("publish")
	app, _ := a.serviceApplication()
	sibling, secret := a.serviceApplication()
	path := appRoot + a.owner.OrganizationID + "/oidc-applications/" + app + "/service-keys"
	old, next := makeServiceKey(t), makeServiceKey(t)
	a.changeKey(a.owner, path, "register", &old, 0, 200)
	local := a.trust(m, app, "", true)["applicationIdentityId"].(string)
	foreign := a.trust(a.third, app, "", true)["applicationIdentityId"].(string)
	a.approveService(a.owner, m, app, id, "read", "publish")
	a.decideService(m, local, id, "subject", "read")
	a.decideService(a.third, app, id, "consumer", "read")
	a.decideService(a.third, foreign, id, "subject", "read")
	first := serviceCaller{a.fixture, identity.ServicePath{OrganizationID: org, ClientID: app, Use: "application"}, &old, ""}
	second := first
	second.OrganizationID = a.third.OrganizationID
	if local == foreign {
		t.Fatal("shared local identity")
	}
	reader := func(c serviceCaller, subject string) libraryCaller {
		return libraryCaller{Mode: "service", Subject: subject, Client: c.ClientID, Actor: subject, Binding: c.BindingID}
	}
	one, two := reader(first, local), reader(second, foreign)
	verifier := a.request(a.third, "POST", resource+"/verifiers", fmt.Sprintf(`{"operation":"issue","displayName":"Catalog","organizationIds":[%q,%q],"expectedResourceRevision":1,"expectedRevision":0}`, org, second.OrganizationID), 200)
	auth := basicCredential(verifier["credentialId"].(string), verifier["secret"].(string))
	library := startLibrary(t, a.fixture, org, api, auth, one)
	branch := startLibrary(t, a.fixture, second.OrganizationID, api, auth, two)
	// One key change at the publisher, no change to either library's approval.
	original := first.issue(uri, read)
	remote := second.issue(uri, read)
	library.read(t, "online", original, &one)
	library.read(t, "offline", remote, nil)
	branch.read(t, "online", remote, &two)
	a.changeKey(a.owner, path, "stage", &next, 10, 200)
	for _, c := range []*serviceCaller{&first, &second} {
		c.inspect(c.issue(uri, read), true)
		c.key = &next
		c.inspect(c.issue(uri, read), true)
	}
	a.changeKey(a.owner, path, "retire", &old, 0, 200)
	a.changeKey(a.owner, path, "stage", &old, 10, 409)
	for _, c := range []serviceCaller{first, second} {
		c.inspect(c.issue(uri, read), true)
		c.key = &old
		c.post("token", c.form(uri, read), 401)
	}
	library.read(t, "online", original, &one)
	branch.read(t, "online", remote, &two)

	install := func() (serviceCaller, string) {
		t.Helper()
		job := a.installation(m, makeServiceKey(t), "Importer", "")
		receipt := a.request(m, "POST", job.path, job.activation, 200)
		job.key.id = receipt["keyId"].(string)
		c := serviceCaller{a.fixture, identity.ServicePath{OrganizationID: org, Use: "account", ClientID: receipt["clientId"].(string)}, &job.key, ""}
		c.post("token", c.form(uri, read), 400)
		a.approveService(m, m, c.ClientID, id, "read")
		account := receipt["serviceAccountId"].(string)
		a.decideService(m, account, id, "subject", "read")
		return c, account
	}
	direct, x := install()
	independent, z := install()
	if x == z || direct.ClientID == independent.ClientID {
		t.Fatal("duplicate installation")
	}
	pending := a.installation(m, makeServiceKey(t), "Importer", "")
	a.raceManagement(m, "POST", pending.path, pending.activation, fmt.Sprintf(`{"operation":"cancel","expectedReview":%q}`, pending.pending["review"]))
	receipt := a.request(m, "GET", pending.path, "", 200)
	if receipt["status"] != "activated" && receipt["status"] != "cancelled" || (receipt["clientId"] != nil) != (receipt["status"] == "activated") {
		t.Fatal("ambiguous enrollment")
	}
	a.request(m, "POST", pending.path, pending.activation, 409)

	host := func(c serviceCaller, account string) serviceCaller {
		t.Helper()
		c.Use = "host"
		c.BindingID = a.trust(m, c.ClientID, account, true)["bindingId"].(string)
		return c
	}
	primary := host(first, x)
	y := a.accountFor(m, "Assistant", newID())
	alternate := host(first, y)
	alternate.post("token", alternate.form(uri, read), 400)
	a.decideService(m, y, id, "subject", "read")
	backup := host(serviceCaller{a.fixture, identity.ServicePath{OrganizationID: org, ClientID: sibling}, nil, secret}, x)
	a.approveService(a.owner, m, sibling, id, "read")
	mixed := primary.form(uri, read, publish)
	primary.post("token", mixed, 400)
	backup.post("token", primary.form(uri, read), 400)
	missing := primary.form(uri, read)
	missing.Del("memberid_binding")
	primary.post("token", missing, 400)
	ambiguous := primary.form(uri, read)
	ambiguous.Add("memberid_binding", alternate.BindingID)
	primary.post("token", ambiguous, 400)
	issue := func(c serviceCaller, subject string) string {
		t.Helper()
		raw := c.issue(uri, read)
		if c.inspect(raw, true)["sub"] != subject {
			t.Fatal("wrong selected subject")
		}
		return raw
	}
	p, q, d := issue(primary, x), issue(backup, x), issue(direct, x)
	other, copyToken := issue(alternate, y), issue(independent, z)
	a.trust(m, app, x, false)
	primary.inspect(p, false)
	primary.post("token", primary.form(uri, read), 400)
	backup.inspect(q, true)
	direct.inspect(d, true)
	alternate.inspect(other, true)
	if a.trust(m, app, x, true)["bindingId"] != primary.BindingID {
		t.Fatal("binding replaced")
	}
	primary.inspect(p, false)
	replacement := issue(primary, x)
	a.decideService(m, x, id, "subject")
	for _, c := range []serviceCaller{primary, backup, direct} {
		c.post("token", c.form(uri, read), 400)
	}
	a.decideService(m, x, id, "subject", "read")
	primary.inspect(replacement, false)
	backup.inspect(q, false)
	direct.inspect(d, false)
	resumed := issue(primary, x)
	fresh := issue(direct, x)
	a.request(m, "PATCH", appRoot+org+"/service-accounts/"+x, `{"expectedRevision":2,"clientAction":"disable"}`, 200)
	direct.post("token", direct.form(uri, read), 401)
	check := &accessFixture{fixture: a.fixture}
	if check.introspect(auth, fresh, 200, false)["active"] != false {
		t.Fatal("disabled installation")
	}
	primary.inspect(resumed, true)
	alternate.inspect(other, true)
	independent.inspect(copyToken, true)
	library.read(t, "online", original, &one)
	branch.read(t, "online", remote, &two)
}

func TestLibraryServiceDelegation(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	a.seedAPIDomain(org, "example.test")
	base := appRoot + org
	register := func(uri string) identity.APIResource {
		body := fmt.Sprintf(`{"displayName":"Catalog","resourceUri":%q,"scopes":[{"name":"read","description":"Read totals","mode":"both"}]}`, uri)
		data, _ := json.Marshal(a.manage("POST", base+"/api-resources", body, 200))
		var api identity.APIResource
		if err := json.Unmarshal(data, &api); err != nil {
			t.Fatal(err)
		}
		return api
	}
	source, target := register("https://catalog.example.test"), register("https://lists.example.test")
	a.decide(org, source.ID, `[{"authority":"resource","scopes":["read"]},{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	app := a.manage("POST", base+"/oidc-applications", `{"displayName":"Library host","clientCredentials":true,"redirectUris":[]}`, 200)
	client := app["application"].(map[string]any)["clientId"].(string)
	key := makeServiceKey(t)
	path := base + "/oidc-applications/" + client + "/service-keys"
	review := a.manage("GET", path, "", 200)
	keys := a.manage("POST", path, fmt.Sprintf(`{"operation":"register","publicKey":%q,"expectedReview":%q}`, key.public, review["review"]), 200)
	key.id = keys["keys"].([]any)[0].(map[string]any)["id"].(string)
	host := serviceCaller{a.fixture, identity.ServicePath{OrganizationID: org, ClientID: client, Use: "host"}, &key, ""}
	f := &assistantFixture{accessFixture: a, host: host, source: source, target: target, verifier: a.verifierFor(target, org)}
	f.account, f.host.BindingID = f.assistant("First assistant")
	f.policy = f.propose(f.host, f.account)
	other, binding := f.assistant("Second assistant")
	second := f.host
	second.BindingID = binding
	secondPolicy := f.propose(second, other)
	for _, role := range []string{"resource", "client", "consumer", "subject"} {
		id := client
		if role == "subject" {
			id = f.account
		}
		path := base + "/service-grants/" + id + "/" + target.ID
		review := a.manage("GET", path, "", 200)
		a.manage("PUT", path, fmt.Sprintf(`{"authority":%q,"scopes":["read"],"expectedReview":%q}`, role, review["review"]), 200)
	}
	member := libraryCaller{Mode: "access", Subject: a.member.ID, Client: exampleClientID}
	first := libraryCaller{Mode: "delegated", Subject: a.member.ID, Client: client, Actor: f.account, Binding: f.host.BindingID, Source: source.ID, Original: exampleClientID}
	another := first
	another.Actor, another.Binding = other, binding
	autonomous := libraryCaller{Mode: "service", Subject: f.account, Client: client, Actor: f.account, Binding: f.host.BindingID}
	catalog := startLibrary(t, a.fixture, org, source, a.verifierFor(source, org), member)
	lists := startLibrary(t, a.fixture, org, target, f.verifier, first, another, autonomous)
	scope := target.ScopeToken("read")
	job := f.host.issue(target.ResourceURI, scope)
	second.post("token", second.form(target.ResourceURI, scope), 400)
	lists.read(t, "offline", job, &autonomous)
	lists.read(t, "offline", job, &autonomous)
	if lists.checks.Load() != 0 {
		t.Fatal("offline operation contacted issuer")
	}
	lists.read(t, "online", job, &autonomous)
	// Force a real introspection error in this isolated issuer.
	eventSQL(t, a.fixture, "ALTER TABLE oauth_api_verifiers RENAME TO unavailable")
	f.introspect(f.verifier, job, 500, false)
	lists.read(t, "online", job, nil)
	lists.read(t, "offline", job, &autonomous)
	eventSQL(t, a.fixture, "ALTER TABLE unavailable RENAME TO oauth_api_verifiers")
	lists.read(t, "online", job, &autonomous)
	// Independent approval never substitutes for the Member's consent.
	ordinary := f.acquire("", "")["access_token"].(string)
	f.host.exchangeService(f.policy, ordinary, target, 400)
	otherGrant := f.acquire(secondPolicy, other)
	// Use a separate browser so expiring this sign-in leaves both the
	// administrator and the second assistant's authorization intact.
	f.browser = browserClient()
	eventSQL(t, a.fixture, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	grants := f.acquire(f.policy, f.account)
	refresh := grants["refresh_token"].(string)
	session, _ := f.grantTarget(refresh)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET expires_at=now()-interval '1 minute' WHERE id=$1", session); err != nil {
		t.Fatal(err)
	}
	rotated := f.scopeRequest(apiRefreshForm(refresh), source.ResourceURI, "")
	f.status(rotated, 200)
	renewed := jsonObject(t, rotated)
	raw := renewed["access_token"].(string)
	if renewed["refresh_token"] == refresh {
		t.Fatal("missing rotation")
	}
	catalog.read(t, "online", raw, &member)
	lists.read(t, "offline", raw, nil)
	second.exchangeService(secondPolicy, raw, target, 400)
	delegated := f.host.exchangeService(f.policy, raw, target, 200)
	lists.read(t, "online", delegated, &first)
	lists.read(t, "offline", delegated, &first)
	f.host.exchangeService(f.policy, delegated, target, 400)
	f.host.exchangeService(f.policy, refresh, target, 400)
	later := second.exchangeService(secondPolicy, otherGrant["access_token"].(string), target, 200)
	lists.read(t, "online", later, &another)
	for _, actor := range []string{f.account, other} {
		view := a.manage("GET", base+"/service-activity/"+actor, "", 200)
		count := 0
		for _, row := range view["recent"].([]any) {
			event := row.(map[string]any)
			if event["clientId"] != client || event["resourceId"] != target.ID {
				t.Fatal("wrong client or resource")
			}
			if event["memberId"] == a.member.ID && event["sourceId"] == source.ID && event["initiatingClientId"] == exampleClientID {
				count++
			}
		}
		if count != 1 {
			t.Fatal("incorrect delegated history")
		}
	}
	f.trustAssistant(f.account, false)
	lists.read(t, "online", delegated, nil)
	lists.read(t, "online", job, nil)
	lists.read(t, "online", later, &another)
	lists.read(t, "offline", job, &autonomous)
	lists.now.Store(int64(f.signedClaims(job)["exp"].(float64)))
	lists.read(t, "offline", job, nil)
}
