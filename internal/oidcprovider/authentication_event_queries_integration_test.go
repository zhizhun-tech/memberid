//go:build integration

package oidcprovider

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestManagementAuthenticationEventQueries(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	f.status(f.call(f.browser, "GET", server.api.URL+"/api/v1/authentication-events", nil, nil), 401)
	server.signIn(f, f.member.ID)
	seedAuthenticationEventQueries(t, f)
	base := "/api/v1/organizations/" + f.member.OrganizationID + "/authentication-events"
	page := server.request("GET", base+"?requestId=shared-request&limit=1", "", 200)
	if len(page["items"].([]any)) != 1 || page["nextAfter"] != nil {
		t.Fatal(page)
	}
	names := page["organizationNames"].(map[string]any)
	if len(names) != 1 || names[f.member.OrganizationID] != "Example Team" {
		t.Fatal("unsafe organization display names", names)
	}
	event := server.request("GET", base+"/local", "", 200)
	for _, field := range []string{"factorId", "sessionId", "actor", "causationId", "callbackStage", "callbackReason"} {
		if _, ok := event[field]; ok {
			t.Fatal("unsafe field", field, event)
		}
	}
	for _, id := range []string{"foreign", "global", "expired", "missing"} {
		server.request("GET", base+"/"+id, "", 404)
	}
	server.request("GET", "/api/v1/authentication-events", "", 403)
	server.request("GET", "/api/v1/authentication-events/global", "", 403)
	server.request("GET", "/api/v1/organizations/"+f.otherMember.OrganizationID+"/authentication-events", "", 403)
	for _, q := range []string{"limit=0", "limit=101", "limit=no", "after=bad", "from=bad", "type=unknown"} {
		server.request("GET", base+"?"+q, "", 400)
	}
	for _, method := range []string{"POST", "PATCH", "DELETE"} {
		r := f.call(server.api.Client(), method, server.api.URL+base, nil, map[string]string{"Authorization": "Bearer " + server.access})
		f.status(r, 405)
	}
	if _, err := f.store.SetExternalDeparture(t.Context(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server.request("GET", base, "", 401)
}

func seedAuthenticationEventQueries(t *testing.T, f *fixture) {
	t.Helper()
	for _, entry := range []struct {
		id, org string
		age     time.Duration
	}{
		{"local", f.member.OrganizationID, 0}, {"foreign", f.otherMember.OrganizationID, 0}, {"global", "", 0}, {"expired", f.member.OrganizationID, 100 * 24 * time.Hour},
	} {
		e := authevent.Event{EventID: entry.id, Type: "grant.revoke", Outcome: "succeeded", OccurredAt: time.Now().UTC().Add(-entry.age), OrganizationID: entry.org, RequestID: "shared-request", FactorID: "global-factor", SessionID: "global-session", Actor: authevent.Actor{Kind: "factor", ID: "global-factor"}, CausationID: "global"}
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.store.Database().Exec(t.Context(), `INSERT INTO authentication_events(event_id,event_type,outcome,organization_id,request_id,occurred_at,data) VALUES($1,$2,$3,$4,$5,$6,$7)`, e.EventID, e.Type, e.Outcome, e.OrganizationID, e.RequestID, e.OccurredAt, data)
		if err != nil {
			t.Fatal(err)
		}
	}
}
