//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (a *applicationAPI) catalog() string {
	a.t.Helper()
	a.seedAPIDomain(a.third.OrganizationID, "catalog.example.test")
	return a.request(a.third, "POST", appRoot+a.third.OrganizationID+"/api-resources", `{"resourceUri":"https://catalog.example.test","displayName":"Catalog","scopes":[{"name":"read","description":"Read catalog","mode":"both"},{"name":"publish","description":"Publish catalog","mode":"application"},{"name":"personal","description":"Own list","mode":"delegated"}]}`, 200)["id"].(string)
}

func grantPath(m identity.Member, id, api string) string {
	return appRoot + m.OrganizationID + "/service-grants/" + id + "/" + api
}

func (a *applicationAPI) decideService(m identity.Member, id, api, authority string, scopes ...string) map[string]any {
	a.t.Helper()
	path := grantPath(m, id, api)
	old := a.request(m, "GET", path, "", 200)
	body, _ := json.Marshal(identity.ServiceGrantChange{ExpectedReview: old["review"].(string), Authority: authority, Scopes: append([]string{}, scopes...)})
	current := a.request(m, "PUT", path, string(body), 200)
	a.request(m, "PUT", path, string(body), 409)
	if old["review"] == current["review"] {
		a.t.Fatal("review unchanged")
	}
	return current
}

func (a *applicationAPI) approveService(controller, consumer identity.Member, client, api string, scopes ...string) {
	a.t.Helper()
	a.decideService(a.third, client, api, "resource", scopes...)
	a.decideService(controller, client, api, "client", scopes...)
	a.decideService(consumer, client, api, "consumer", scopes...)
}

func (a *applicationAPI) directClient(m identity.Member, account string) string {
	a.t.Helper()
	return a.request(m, "PATCH", appRoot+m.OrganizationID+"/service-accounts/"+account, `{"expectedRevision":1,"clientAction":"register"}`, 200)["clientId"].(string)
}

func TestServiceGrantPaths(t *testing.T) {
	a := newApplicationAPI(t)
	ctx, org := t.Context(), a.consumer.OrganizationID
	api := a.catalog()
	worker := a.accountFor(a.consumer, "Assistant", "11111111-1111-4111-8111-111111111111")
	other := a.accountFor(a.consumer, "Second", "22222222-2222-4222-8222-222222222222")
	first, _ := a.serviceApplication()
	second, _ := a.serviceApplication()
	direct := a.directClient(a.consumer, worker)
	separate := a.directClient(a.consumer, other)
	host := a.trust(a.consumer, first, worker, true)
	alt := a.trust(a.consumer, second, worker, true)
	local := a.trust(a.consumer, first, "", true)["applicationIdentityId"].(string)
	foreign := a.trust(a.third, first, "", true)["applicationIdentityId"].(string)
	a.request(a.owner, "GET", grantPath(a.owner, worker, api), "", 404)
	a.request(a.consumer, "GET", grantPath(a.consumer, foreign, api), "", 404)
	a.request(a.third, "GET", grantPath(a.consumer, worker, api), "", 403)
	a.request(a.owner, "GET", grantPath(a.owner, first, api), "", 404)
	preview := a.request(a.third, "GET", grantPath(a.third, direct, api), "", 200)
	if preview["displayName"] == "Assistant" || len(preview["paths"].([]any)) != 0 {
		t.Fatal("local subject leaked")
	}
	a.request(a.third, "PUT", grantPath(a.third, direct, api), fmt.Sprintf(`{"expectedReview":%q,"authority":"resource","scopes":["personal"]}`, preview["review"]), 400)
	a.approveService(a.owner, a.consumer, first, api, "read")
	a.approveService(a.owner, a.consumer, second, api, "read", "publish")
	a.approveService(a.consumer, a.consumer, direct, api, "read", "publish")
	a.approveService(a.consumer, a.consumer, separate, api, "read")
	a.decideService(a.consumer, other, api, "subject", "read")
	a.decideService(a.consumer, local, api, "subject", "read")
	a.decideService(a.third, first, api, "consumer", "read")
	a.decideService(a.third, foreign, api, "subject", "read")
	if len(a.request(a.owner, "GET", grantPath(a.owner, first, api), "", 200)["paths"].([]any)) != 0 {
		t.Fatal("consumer list leaked")
	}
	path := serviceAccessPath(org, second, worker)
	before := a.request(a.consumer, "GET", path, "", 200)
	a.decideService(a.consumer, worker, api, "subject", "read")
	a.request(a.consumer, "PUT", path, fmt.Sprintf(`{"expectedReview":%q,"enabled":false}`, before["review"]), 409)
	p := identity.ServicePath{OrganizationID: org, ClientID: first, Use: "host", BindingID: host["bindingId"].(string)}
	q := identity.ServicePath{OrganizationID: org, ClientID: second, Use: "host", BindingID: alt["bindingId"].(string)}
	d := identity.ServicePath{OrganizationID: org, ClientID: direct, Use: "account"}
	f := identity.ServicePath{OrganizationID: a.third.OrganizationID, ClientID: first, Use: "application"}
	s := identity.ServicePath{OrganizationID: org, ClientID: separate, Use: "account"}
	check := func(path identity.ServicePath, want bool, names ...string) string {
		t.Helper()
		var scopes []string
		for _, name := range names {
			scopes = append(scopes, api+"/"+name)
		}
		v, err := identity.ReadServiceAuthorization(ctx, a.store.Database(), path, api, scopes)
		if (err == nil) != want || want && len(v.Revisions) != len(scopes) {
			t.Fatal("unexpected permission", path.Use, names, err)
		}
		return v.Version
	}
	read := check(q, true, "read")
	check(q, false, "publish")
	check(d, false, "personal")
	expanded := a.decideService(a.consumer, worker, api, "subject", "read", "publish")
	if len(expanded["paths"].([]any)) != 3 || len(a.request(a.consumer, "GET", path, "", 200)["permissions"].([]any)) != 2 {
		t.Fatal("missing impact")
	}
	check(p, false, "read", "publish")
	check(p, true, "read")
	publish := check(q, true, "publish")
	check(d, true, "read", "publish")
	check(s, false, "publish")
	if read != check(q, true, "read") {
		t.Fatal("unrelated approval changed")
	}
	a.trust(a.consumer, second, worker, false)
	check(q, false, "read")
	check(d, true, "publish")
	check(p, true, "read")
	a.trust(a.consumer, second, worker, true)
	if publish == check(q, true, "publish") {
		t.Fatal("restored old generation after trust loss")
	}
	a.decideService(a.consumer, worker, api, "subject", "publish")
	check(p, false, "read")
	check(identity.ServicePath{OrganizationID: org, ClientID: first, Use: "application"}, true, "read")
	check(q, false, "read")
	check(d, false, "read")
	check(s, true, "read")
	check(f, true, "read")
	a.decideService(a.consumer, worker, api, "subject", "read", "publish")
	if read == check(q, true, "read") {
		t.Fatal("restored withdrawn permission")
	}
	item := appRoot + org + "/service-accounts/" + worker
	a.request(a.consumer, "PATCH", item, `{"expectedRevision":2,"status":"suspended"}`, 200)
	check(q, false, "read")
	check(d, false, "read")
	a.request(a.consumer, "PATCH", item, `{"expectedRevision":3,"status":"active"}`, 200)
	check(d, true, "publish")
	a.decideService(a.third, second, api, "resource", "read")
	check(q, false, "publish")
	check(q, true, "read")
	a.decideService(a.third, second, api, "resource", "read", "publish")
	a.decideService(a.owner, second, api, "client", "read", "publish")
	check(q, false, "publish")
	a.decideService(a.consumer, second, api, "consumer", "read", "publish")
	check(q, true, "publish")
	a.request(a.third, "PATCH", appRoot+a.third.OrganizationID+"/api-resources/"+api, `{"expectedRevision":1,"displayName":"Catalog","scopes":[{"name":"read","description":"Read","mode":"both"},{"name":"publish","description":"Personal","mode":"delegated"}]}`, 200)
	check(q, true, "read")
	check(q, false, "publish")
	check(d, false, "publish")
	a.request(a.third, "PATCH", appRoot+a.third.OrganizationID+"/api-resources/"+api, `{"expectedRevision":2,"displayName":"Catalog","scopes":[{"name":"read","description":"Read","mode":"both"},{"name":"publish","description":"Publish","mode":"both"}]}`, 200)
	check(d, false, "publish")
	a.request(a.consumer, "PATCH", item, `{"expectedRevision":4,"clientAction":"retire"}`, 200)
	check(d, false, "read")
	check(q, true, "read")
	a.decideService(a.consumer, worker, api, "subject")
	check(q, false, "read")
	check(p, false, "read")
	check(s, true, "read")
}

func TestCoincidentServiceGrantRoles(t *testing.T) {
	a := newApplicationAPI(t)
	api := a.catalog()
	account := a.accountFor(a.third, "Importer", "11111111-1111-4111-8111-111111111111")
	client := a.directClient(a.third, account)
	path := identity.ServicePath{OrganizationID: a.third.OrganizationID, ClientID: client, Use: "account"}
	current := func() error {
		_, err := identity.ReadServiceAuthorization(t.Context(), a.store.Database(), path, api, []string{api + "/read"})
		return err
	}
	a.approveService(a.third, a.third, client, api, "read")
	if current() != identity.ErrIneligible {
		t.Fatal("missing subject approval")
	}
	a.decideService(a.third, account, api, "subject", "read")
	if err := current(); err != nil {
		t.Fatal(err)
	}
	a.decideService(a.third, client, api, "consumer")
	if current() != identity.ErrIneligible {
		t.Fatal("consumer withdrawal failed")
	}
	a.decideService(a.third, client, api, "consumer", "read")
	item := appRoot + a.third.OrganizationID + "/api-resources/" + api
	a.request(a.third, "PATCH", item, `{"expectedRevision":1,"enabled":false}`, 200)
	if err := current(); err != identity.ErrNotFound {
		t.Fatal("suspended API was available", err)
	}
	a.request(a.third, "PATCH", item, `{"expectedRevision":2,"enabled":true}`, 200)
	if err := current(); err != nil {
		t.Fatal("lost approvals after suspension", err)
	}
	a.request(a.third, "PATCH", item, `{"expectedRevision":3,"enabled":false}`, 200)
	a.decideService(a.third, client, api, "consumer")
	a.request(a.third, "PATCH", item, `{"expectedRevision":4,"enabled":true}`, 200)
	if current() != identity.ErrIneligible {
		t.Fatal("restored a withdrawn consumer approval")
	}
}

func TestRaceServiceGrantReview(t *testing.T) {
	a := newApplicationAPI(t)
	client, _ := a.serviceApplication()
	api := a.catalog()
	path := grantPath(a.third, client, api)
	before := a.request(a.third, "GET", path, "", 200)
	body := func(scope string) string {
		return fmt.Sprintf(`{"authority":"resource","scopes":[%q],"expectedReview":%q}`, scope, before["review"])
	}
	a.raceManagement(a.third, "PUT", path, body("read"), body("publish"))
}

func (a *applicationAPI) raceManagement(m identity.Member, method, path, first, second string) {
	t := a.t
	t.Helper()
	request := func(body string) int {
		req, err := http.NewRequestWithContext(t.Context(), method, a.server.URL+path, strings.NewReader(body))
		if err != nil {
			return 0
		}
		req.Header.Set("Authorization", "Bearer "+a.tokens[m.ID])
		req.Header.Set("Content-Type", "application/json")
		r, err := a.server.Client().Do(req)
		if err != nil {
			return 0
		}
		defer r.Body.Close()
		return r.StatusCode
	}
	results := make(chan int, 2)
	go func() { results <- request(first) }()
	go func() { results <- request(second) }()
	x, y := <-results, <-results
	if (x != 200 || y != 409) && (x != 409 || y != 200) {
		t.Fatal("concurrent edit", x, y)
	}
}
