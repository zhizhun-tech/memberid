//go:build integration

package oidcprovider

import (
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// The signed inputs are synthetic. Resolve actual service paths and compare
// them with the trust audit records without enabling service token issuance.
func TestServiceActorEvidence(t *testing.T) {
	a := newApplicationAPI(t)
	ctx, org := t.Context(), a.consumer.OrganizationID
	client, _ := a.serviceApplication()
	first := a.accountFor(a.consumer, "Assistant", "11111111-1111-4111-8111-111111111111")
	second := a.accountFor(a.consumer, "Assistant", "22222222-2222-4222-8222-222222222222")
	config := a.service.configuration
	now := a.service.now()
	target := identity.APIResource{ID: "20000000-0000-4000-8000-000000000001", Enabled: true, ResourceURI: "https://reports.example.test",
		Scopes: []identity.APIScope{{Name: "read", Mode: "both"}}}
	const source = "20000000-0000-4000-8000-000000000002"
	type evidence struct {
		subject identity.ServiceSubject
		claims  *apiAccessClaims
		raw     string
	}
	issueFixture := func(account string) evidence {
		t.Helper()
		reviewed := a.trust(a.consumer, client, account, true)
		binding := reviewed["bindingId"].(string)
		path := identity.ServicePath{OrganizationID: org, ClientID: client, Use: "host", BindingID: binding}
		subject, err := identity.ResolveServiceSubject(ctx, a.store.Database(), path)
		if err != nil {
			t.Fatal(err)
		}
		raw := a.signClaimsWithType(map[string]any{
			"iss": config.Issuer, "aud": []string{target.ResourceURI}, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": newID(),
			"tokenUse": "delegated", "sub": a.consumer.ID, "org_id": org, "client_id": client, "scope": target.ScopeToken("read"),
			"service": apiServiceActor{Kind: subject.Kind, Subject: subject.ID, BindingID: binding},
			"act":     map[string]string{"iss": config.Issuer, "sub": source}, "original_client_id": exampleClientID,
		}, "at+jwt")
		c, err := verifyAPIProfile(raw, config.Issuer, config.JWKS(), target, now, true)
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		if err := a.store.Database().QueryRow(ctx, `SELECT EXISTS(SELECT FROM management_events WHERE action='serviceAccount.trust'
 AND actor=$1 AND changes->>'serviceAccountId'=$2 AND changes->>'bindingId'=$3 AND changes->>'clientId'=$4)`,
			a.consumer.ID, c.Service.Subject, c.Service.BindingID, c.ClientID).Scan(&found); err != nil || !found {
			t.Fatal("missing actor evidence", err)
		}
		return evidence{subject, c, raw}
	}
	x, y := issueFixture(first), issueFixture(second)
	current := func(record evidence) bool {
		subject, err := identity.ResolveServiceSubject(ctx, a.store.Database(), record.subject.ServicePath)
		return err == nil && subject == record.subject && subject.ID == record.claims.Service.Subject && subject.BindingID == record.claims.Service.BindingID
	}
	if !current(x) || !current(y) || x.claims.Subject != y.claims.Subject || x.claims.Service.Subject == y.claims.Service.Subject || current(evidence{x.subject, y.claims, y.raw}) {
		t.Fatal("ambiguous service actor")
	}
	a.trust(a.consumer, client, first, false)
	if current(x) || !current(y) {
		t.Fatal("incorrect withdrawal scope")
	}
	if _, err := verifyAPIProfile(x.raw, config.Issuer, config.JWKS(), target, now, true); err != nil {
		t.Fatal("offline signature check depended on online state", err)
	}
	a.trust(a.consumer, client, first, true)
	if current(x) {
		t.Fatal("renewed trust restored old evidence")
	}
}
