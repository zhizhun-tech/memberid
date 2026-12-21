//go:build integration

package oidcprovider

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (a *applicationAPI) enrollScanner(m identity.Member) (serviceCaller, string) {
	a.t.Helper()
	job := a.installation(m, makeServiceKey(a.t), "Private scanner", "")
	receipt := a.request(m, "POST", job.path, job.activation, 200)
	job.key.id = receipt["keyId"].(string)
	path := identity.ServicePath{OrganizationID: m.OrganizationID, Use: "account", ClientID: receipt["clientId"].(string)}
	return serviceCaller{a.fixture, path, &job.key, ""}, receipt["serviceAccountId"].(string)
}

func batchJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func batchRows(t *testing.T, response map[string]any, count int) []identity.ServiceGrantBatchRow {
	t.Helper()
	var result identity.ServiceGrantBatchResult
	if err := json.Unmarshal([]byte(batchJSON(response)), &result); err != nil || len(result.Rows) != count {
		t.Fatalf("batch returned %d rows, want %d: %v", len(result.Rows), count, err)
	}
	return result.Rows
}

func TestServiceGrantBatchInstallations(t *testing.T) {
	a := newApplicationAPI(t)
	m, resource := a.consumer, a.catalog()
	uri, read := "https://catalog.example.test", resource+"/read"
	var clients []string
	var scanners []serviceCaller
	var accounts []string
	for range 100 {
		c, account := a.enrollScanner(m)
		clients = append(clients, c.ClientID)
		scanners = append(scanners, c)
		accounts = append(accounts, account)
	}
	var later serviceCaller
	for _, role := range []string{"resource", "client", "consumer", "subject"} {
		admin := m
		if role == "resource" {
			admin = a.third
		}
		path := appRoot + admin.OrganizationID + "/service-grant-batches/" + resource
		input := identity.ServiceGrantBatchInput{ConsumerID: m.OrganizationID, Authority: role, Scopes: []string{"read"}, ClientIDs: clients}
		preview := a.request(admin, "POST", path, batchJSON(input), 200)
		if role == "resource" && (strings.Contains(batchJSON(preview), "Private scanner") || strings.Contains(batchJSON(preview), accounts[0])) {
			t.Fatal("foreign API owner learned a local account")
		}
		input.ExpectedReviews = map[string]string{}
		for i, row := range batchRows(t, preview, 100) {
			if row.ClientID != clients[i] || row.Status != "ready" || row.Review == "" || row.Grant == nil ||
				role == "subject" && row.Grant.RecipientID != accounts[i] {
				t.Fatal("wrong review", role, i, row.Status)
			}
			input.ExpectedReviews[row.ClientID] = row.Review
		}
		batchID := newID()
		item := path + "/" + batchID
		if role == "subject" {
			later, _ = a.enrollScanner(m)
			delete(input.ExpectedReviews, clients[99])
			a.decideService(m, clients[98], resource, "consumer")
		}
		out := a.request(admin, "PUT", item, batchJSON(input), 200)
		for i, row := range batchRows(t, out, 100) {
			want := "approved"
			if role == "subject" && i == 99 {
				want = "excluded"
			}
			if role == "subject" && i == 98 {
				want = "changed"
			}
			if row.ClientID != clients[i] || row.Status != want {
				t.Fatal("wrong result", role, i, row.Status)
			}
		}
		if !reflect.DeepEqual(out, a.request(admin, "GET", item, "", 200)) {
			t.Fatal("lost response could not be reconciled")
		}
		a.request(admin, "PUT", item, batchJSON(input), 409)
		var count int
		err := a.store.Database().QueryRow(t.Context(), `SELECT count(*) FROM management_events e
 JOIN service_grants g ON g.recipient_id::text=e.changes->>'recipientId' AND g.resource_id::text=e.changes->>'resourceId'
 AND g.permission='read' AND g.revision::text=e.changes->'revisions'->>'read'
 WHERE e.action=$1 AND e.changes->>'batchId'=$2 AND e.actor=$3 AND e.changes->>'resourceId'=$4
 AND e.changes->>'review'<>e.previous->>'review'`, "serviceGrant."+role, batchID, admin.ID, resource).Scan(&count)
		want := 100
		if role == "subject" {
			want = 98
		}
		if err != nil || count != want {
			t.Fatal("decision audit", role, count, err)
		}
	}
	later.post("token", later.form(uri, read), 400)
	for _, i := range []int{98, 99} {
		scanners[i].post("token", scanners[i].form(uri, read), 400)
	}
	first, peer := scanners[0], scanners[1]
	token, other := first.issue(uri, read), peer.issue(uri, read)
	a.decideService(m, accounts[0], resource, "subject")
	first.inspect(token, false)
	first.post("token", first.form(uri, read), 400)
	peer.inspect(other, true)
	peer.inspect(peer.issue(uri, read), true)
	// A replacement can keep the account, but must start with a new client.
	path := appRoot + m.OrganizationID + "/service-accounts/" + accounts[1]
	a.request(m, "PATCH", path, `{"expectedRevision":2,"clientAction":"retire"}`, 200)
	replacement := a.installation(m, makeServiceKey(t), "Replacement", accounts[1])
	receipt := a.request(m, "POST", replacement.path, replacement.activation, 200)
	replacement.key.id = receipt["keyId"].(string)
	peer.ClientID = receipt["clientId"].(string)
	peer.key = &replacement.key
	if peer.ClientID == clients[1] {
		t.Fatal("retired client was reused")
	}
	peer.post("token", peer.form(uri, read), 400)
}

func TestServiceGrantBatchConcurrentWithdrawal(t *testing.T) {
	a := newApplicationAPI(t)
	m, resource := a.consumer, a.catalog()
	c, _ := a.enrollScanner(m)
	a.approveService(m, m, c.ClientID, resource, "read")
	path := appRoot + m.OrganizationID + "/service-grant-batches/" + resource
	input := identity.ServiceGrantBatchInput{ConsumerID: m.OrganizationID, Authority: "subject", Scopes: []string{"read"}, ClientIDs: []string{c.ClientID}}
	row := batchRows(t, a.request(m, "POST", path, batchJSON(input), 200), 1)[0]
	input.ExpectedReviews = map[string]string{c.ClientID: row.Review}
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.decideService(a.third, c.ClientID, resource, "resource")
	}()
	status := batchRows(t, a.request(m, "PUT", path+"/"+newID(), batchJSON(input), 200), 1)[0].Status
	<-done
	if status != "changed" && status != "approved" {
		t.Fatal("unexpected concurrent result", status)
	}
	c.post("token", c.form("https://catalog.example.test", resource+"/read"), 400)
	a.decideService(a.third, c.ClientID, resource, "resource", "read")
	c.post("token", c.form("https://catalog.example.test", resource+"/read"), 400)
}

func TestServiceGrantBatchBoundaries(t *testing.T) {
	a := newApplicationAPI(t)
	m, resource := a.consumer, a.catalog()
	c, account := a.enrollScanner(m)
	foreign, _ := a.enrollScanner(a.owner)
	path := appRoot + a.third.OrganizationID + "/service-grant-batches/" + resource
	input := identity.ServiceGrantBatchInput{ConsumerID: m.OrganizationID, Authority: "resource", Scopes: []string{"read"}, ClientIDs: []string{c.ClientID, foreign.ClientID}}
	preview := func() []identity.ServiceGrantBatchRow {
		t.Helper()
		return batchRows(t, a.request(a.third, "POST", path, batchJSON(input), 200), len(input.ClientIDs))
	}
	rows := preview()
	if rows[1].Status != "unavailable" || rows[1].Grant != nil || rows[1].Review != "" {
		t.Fatal("cross-organization review")
	}
	input.ClientIDs = []string{c.ClientID, c.ClientID}
	a.request(a.third, "POST", path, batchJSON(input), 400)
	input.ClientIDs = []string{c.ClientID}
	input.ExpectedReviews = map[string]string{foreign.ClientID: rows[0].Review}
	a.request(a.third, "PUT", path+"/"+newID(), batchJSON(input), 400)
	input.ExpectedReviews = map[string]string{c.ClientID: rows[0].Review}
	if batchRows(t, a.request(a.third, "PUT", path+"/"+newID(), batchJSON(input), 200), 1)[0].Status != "changed" {
		t.Fatal("modified list accepted")
	}
	input.ExpectedReviews = nil
	input.Scopes = []string{"read", "personal"}
	if preview()[0].Review != "" {
		t.Fatal("partial approval of mixed request")
	}
	input.Scopes = []string{"read"}
	snapshot := preview()[0].Review
	input.ExpectedReviews = map[string]string{c.ClientID: snapshot}
	input.Scopes = []string{"read", "publish"}
	if batchRows(t, a.request(a.third, "PUT", path+"/"+newID(), batchJSON(input), 200), 1)[0].Status != "changed" {
		t.Fatal("changed scopes accepted")
	}
	input.Scopes = []string{"read"}
	item := path + "/" + newID()
	a.raceManagement(a.third, "PUT", item, batchJSON(input), batchJSON(input))
	a.request(m, "GET", item, "", 403)
	a.request(a.platform, "GET", item, "", 404)
	input.ExpectedReviews = nil
	if preview()[0].Status != "unchanged" {
		t.Fatal("missing existing grant")
	}
	input.Scopes = []string{"publish"}
	if next := preview()[0].Proposed; !reflect.DeepEqual(next, []string{"publish", "read"}) {
		t.Fatal("lost existing approval")
	}
	a.decideService(m, c.ClientID, resource, "client", "read")
	a.decideService(m, c.ClientID, resource, "consumer", "read")
	path = appRoot + m.OrganizationID + "/service-grant-batches/" + resource
	input.Authority = "subject"
	input.Scopes = []string{"read"}
	rows = batchRows(t, a.request(m, "POST", path, batchJSON(input), 200), 1)
	host, _ := a.serviceApplication()
	a.trust(m, host, account, true)
	if batchRows(t, a.request(m, "POST", path, batchJSON(input), 200), 1)[0].Status != "individual" {
		t.Fatal("hosting requires separate impact review")
	}
	input.ExpectedReviews = map[string]string{c.ClientID: rows[0].Review}
	if batchRows(t, a.request(m, "PUT", path+"/"+newID(), batchJSON(input), 200), 1)[0].Status != "changed" {
		t.Fatal("stale hosting review")
	}
	a.trust(m, host, account, false)
	input.ExpectedReviews = nil
	rows = batchRows(t, a.request(m, "POST", path, batchJSON(input), 200), 1)
	input.ExpectedReviews = map[string]string{c.ClientID: rows[0].Review}
	if _, err := a.store.Database().Exec(t.Context(), "DELETE FROM administrators WHERE member_id=$1", identity.ParseKey[identity.Member](m.ID)); err != nil {
		t.Fatal(err)
	}
	a.request(m, "PUT", path+"/"+newID(), batchJSON(input), 403)
	c.post("token", c.form("https://catalog.example.test", resource+"/read"), 400)
}
