//go:build integration

package oidcprovider

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Queue the permission change before issuance on the shared policy lock.
// The request has already authenticated when we release the blocker.
func TestServiceTokenRaces(t *testing.T) {
	a := newApplicationAPI(t)
	ctx, org := t.Context(), a.consumer.OrganizationID
	id := a.catalog()
	client, _ := a.serviceApplication()
	key := makeServiceKey(t)
	keys := appRoot + a.owner.OrganizationID + "/oidc-applications/" + client + "/service-keys"
	a.changeKey(a.owner, keys, "register", &key, 0, 200)
	worker := a.accountFor(a.consumer, "Assistant", "11111111-1111-4111-8111-111111111111")
	binding := a.trust(a.consumer, client, worker, true)["bindingId"].(string)
	a.approveService(a.owner, a.consumer, client, id, "read")
	grant := func(scopes ...string) { a.decideService(a.consumer, worker, id, "subject", scopes...) }
	grant("read")
	c := serviceCaller{a.fixture, identity.ServicePath{OrganizationID: org, ClientID: client, Use: "host", BindingID: binding}, &key, ""}
	const uri = "https://catalog.example.test"
	scope := id + "/read"
	race := func(change func(), want int) string {
		t.Helper()
		token := c.issue(uri, scope)
		tx, err := a.store.Database().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(782348913)"); err != nil {
			t.Fatal(err)
		}
		wait := func(mode string) {
			t.Helper()
			deadline := time.Now().Add(10 * time.Second)
			for {
				var queued bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND locktype='advisory' AND objid=782348913 AND NOT granted AND mode=$1)`, mode).Scan(&queued); err != nil {
					t.Fatal(err)
				}
				if queued {
					return
				}
				if time.Now().After(deadline) {
					t.Fatal("request did not wait for policy", mode)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		changed, issued := make(chan struct{}), make(chan struct{})
		go func() { defer close(changed); change() }()
		wait("ExclusiveLock")
		go func() { defer close(issued); c.post("token", c.form(uri, scope), want) }()
		wait("ShareLock")
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		<-changed
		<-issued
		return token
	}
	api := appRoot + a.third.OrganizationID + "/api-resources/" + id
	previous := race(func() { a.request(a.third, "PATCH", api, `{"expectedRevision":1,"enabled":false}`, 200) }, 400)
	c.inspect(previous, false)
	a.request(a.third, "PATCH", api, `{"expectedRevision":2,"enabled":true}`, 200)
	c.inspect(previous, true)
	app := appRoot + a.owner.OrganizationID + "/oidc-applications/" + client + "/status"
	previous = race(func() { a.request(a.owner, "PUT", app, `{"expectedRevision":1,"enabled":false}`, 200) }, 401)
	a.request(a.owner, "PUT", app, `{"expectedRevision":2,"enabled":true}`, 200)
	c.inspect(previous, true)
	previous = race(func() { grant() }, 400)
	grant("read")
	c.inspect(previous, false)
	previous = race(func() { a.trust(a.consumer, client, worker, false) }, 400)
	a.trust(a.consumer, client, worker, true)
	c.inspect(previous, false)
	item := appRoot + org + "/service-accounts/" + worker
	previous = race(func() { a.request(a.consumer, "PATCH", item, `{"expectedRevision":1,"status":"suspended"}`, 200) }, 400)
	a.request(a.consumer, "PATCH", item, `{"expectedRevision":2,"status":"active"}`, 200)
	c.inspect(previous, false)
	disabled := "disabled"
	var impact *identity.AdministratorImpact
	operator := identity.OperatorPrincipal()
	if _, err := a.store.UpdateOrganization(ctx, operator, org, identity.OrganizationChange{Status: &disabled}); !errors.As(err, &impact) || impact.Confirmation == "" {
		t.Fatal("expected organization impact review")
	}
	state := func(status string) {
		principal := operator
		if status == disabled {
			principal = operator.WithImpactConfirmation(impact.Confirmation)
		}
		if _, err := a.store.UpdateOrganization(ctx, principal, org, identity.OrganizationChange{Status: &status}); err != nil {
			t.Error(err)
		}
	}
	previous = race(func() { state("disabled") }, 400)
	state("enabled")
	c.inspect(previous, false)
	next := makeServiceKey(t)
	a.changeKey(a.owner, keys, "stage", &next, 10, 200)
	previous = race(func() { a.changeKey(a.owner, keys, "retire", &key, 0, 200) }, 401)
	c.key = &next
	// Ordinary key retirement preserves existing authorization.
	c.inspect(previous, true)
	c.issue(uri, scope)
}
