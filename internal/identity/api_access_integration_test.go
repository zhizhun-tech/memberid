//go:build integration

package identity

import (
	"errors"
	"strings"
	"testing"
)

func TestAPIApprovalAuthorityAndReview(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	service := NewManagementService(s, nil, nil, 0)
	admin := func(n int) (string, Principal) {
		org, _ := organizationAndMember(t, s)
		m, f := administratorMember(t, s, org.ID, n)
		return org.ID, administratorActor(t, s, m, f).Principal()
	}
	owner, resourceAdmin := admin(73)
	publisher, clientAdmin := admin(74)
	org, consumerAdmin := admin(75)
	r, err := service.CreateAPIResource(ctx, resourceAdmin, owner, apiTestIssuer, apiTestInput("https://reports.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := service.CreateOIDCApplication(ctx, clientAdmin, publisher, OIDCApplication{DisplayName: "Reader", RedirectURIs: []string{"https://app.example.test/callback"}, Audience: OIDCEnrollable}, strings.Repeat("a", 64), OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(enabled bool) {
		t.Helper()
		if err := service.SetOIDCEnablement(ctx, consumerAdmin, org, client.ClientID, enabled); err != nil {
			t.Fatal(err)
		}
	}
	enroll(true)
	get := func(p Principal, id string, want error) APIAccessReview {
		t.Helper()
		v, err := service.APIAccess(ctx, p, id, client.ClientID, r.ID)
		if !errors.Is(err, want) {
			t.Fatalf("review: got %v, want %v", err, want)
		}
		return v
	}
	put := func(p Principal, v APIAccessReview, want error, changes ...APIDecision) {
		t.Helper()
		err := service.SetAPIAccess(ctx, p, v.OrganizationID, client.ClientID, r.ID, APIAccessChange{ExpectedReview: v.Review, Decisions: changes})
		if !errors.Is(err, want) {
			t.Fatalf("decision: got %v, want %v", err, want)
		}
	}
	get(consumerAdmin, owner, ErrForbidden)
	get(OperatorPrincipal(), owner, ErrForbidden)
	get(consumerAdmin, org, ErrNotFound)
	offer := APIDecision{Authority: "resource", Scopes: []string{"read"}}
	selectRead := APIDecision{Authority: "client", Scopes: []string{"read"}}
	accept := APIDecision{Authority: "consumer", Scopes: []string{"read"}}
	v := get(resourceAdmin, owner, nil)
	put(clientAdmin, v, ErrForbidden, offer)
	put(resourceAdmin, v, ErrForbidden, offer, selectRead)
	get(clientAdmin, publisher, ErrNotFound)
	put(resourceAdmin, v, nil, offer)
	v = get(clientAdmin, publisher, nil)
	if len(v.Available) != 1 || v.Available[0].Name != "read" || len(v.Decisions) != 2 {
		t.Fatal("publisher visibility", v)
	}
	put(clientAdmin, v, nil, selectRead)
	v = get(consumerAdmin, org, nil)
	if len(v.Decisions) != 1 || v.Decisions[0].Authority != "consumer" || len(v.Available) != 1 {
		t.Fatal("consumer visibility", v)
	}
	put(consumerAdmin, v, nil, accept)
	current := get(consumerAdmin, org, nil)
	enroll(false)
	enroll(true)
	put(consumerAdmin, current, ErrConflict, accept)
	if _, err := ReadApprovedAPI(ctx, s.pool, org, client.ClientID, r.ID); !errors.Is(err, ErrIneligible) {
		t.Fatal("approval survived re-enrollment", err)
	}
	put(consumerAdmin, get(consumerAdmin, org, nil), nil, accept)
	current = get(resourceAdmin, owner, nil)
	_, err = service.UpdateOIDCApplication(ctx, clientAdmin, publisher, client.ClientID, OIDCApplicationChange{ExpectedRevision: client.Revision, DisplayName: client.DisplayName, RedirectURIs: []string{"https://app.example.test/new"}}, OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	put(resourceAdmin, current, ErrConflict, offer)
	get(consumerAdmin, org, ErrNotFound)
	if _, err := ReadApprovedAPI(ctx, s.pool, org, client.ClientID, r.ID); !errors.Is(err, ErrIneligible) {
		t.Fatal("approval survived a recipient change", err)
	}
}
