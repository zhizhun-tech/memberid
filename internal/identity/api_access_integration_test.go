//go:build integration

package identity

import (
	"errors"
	"strings"
	"testing"
)

func TestAPIApprovalAuthorityAndReview(t *testing.T) {
	t.Run("UUID reviews", func(t *testing.T) { testAPIReview(t, false) })
	t.Run("stored original reviews", func(t *testing.T) { testAPIReview(t, true) })
}

func testAPIReview(t *testing.T, original bool) {
	ctx := t.Context()
	var s *Store
	if original {
		s = Schema52Fixture(t)
	} else {
		s = testStore(t)
	}
	service := NewManagementService(s, nil, nil, 0)
	admin := func(n int) (string, Principal) {
		org, _ := organizationAndMember(t, s)
		m, f := administratorMember(t, s, org.ID, n)
		return org.ID, administratorActor(t, s, m, f).Principal()
	}
	owner, resourceAdmin := admin(73)
	if !original {
		seedVerifiedDomain(t, s, owner, "example.test")
	}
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
	if original {
		seedSourceEnrollment(t, s, org, client.ClientID)
	} else {
		enroll(true)
	}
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
	if original {
		get(consumerAdmin, org, ErrNotFound)
	} else if review := get(consumerAdmin, org, nil); len(review.Available) != 2 || len(review.Selected) != 0 || len(review.Decisions) != 1 || review.Decisions[0].Authority != "consumer" {
		t.Fatal("expected undeclared open permissions for consumer review only")
	}
	offer := APIDecision{Authority: "resource", Scopes: []string{"read"}}
	selectRead := APIDecision{Authority: "client", Scopes: []string{"read"}}
	accept := APIDecision{Authority: "consumer", Scopes: []string{"read"}}
	if !original {
		accept.Selections = []APIScopeSelection{{Scope: "read", Mode: "all"}}
	}
	v := get(resourceAdmin, owner, nil)
	put(clientAdmin, v, ErrForbidden, offer)
	put(resourceAdmin, v, ErrForbidden, offer, selectRead)
	if original {
		get(clientAdmin, publisher, ErrNotFound)
	} else if v := get(clientAdmin, publisher, nil); len(v.Available) != 2 || v.ClientRestricted {
		t.Fatal("new permissions were not requestable by default")
	}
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
	if original {
		target, err := service.CreateAPIResource(ctx, resourceAdmin, owner, apiTestIssuer, apiTestInput("https://analytics.example.test"))
		if err != nil {
			t.Fatal(err)
		}
		proposal, err := service.ProposeDelegation(ctx, consumerAdmin, org, DelegationInput{
			ClientID: client.ClientID, SourceID: r.ID, SourceScope: "read", TargetID: target.ID, TargetScopes: []string{"read"},
		})
		if err != nil {
			t.Fatal(err)
		}
		old := installOriginalReviews(t, s, current, proposal)
		put(consumerAdmin, old, ErrConflict, accept)
		put(consumerAdmin, current, nil, accept)
		if refreshed := get(consumerAdmin, org, nil); refreshed.Review != current.Review {
			t.Fatal("recognizing an original approval changed the revision")
		}
		if _, err := ReadApprovedAPI(ctx, s.pool, org, client.ClientID, r.ID); err != nil {
			t.Fatal("current original approval was lost", err)
		}
		if _, err := readDelegation(ctx, s.pool, proposal.ID); err != nil {
			t.Fatal("current original delegation was lost", err)
		}
		for _, digest := range []string{"", strings.Repeat("a", 64), "v3:unknown"} {
			if _, err := s.pool.Exec(ctx, "UPDATE oauth_api_delegations SET reviewed=$1 WHERE id=$2", digest, ParseKey[APIDelegation](proposal.ID)); err != nil {
				t.Fatal(err)
			}
			if _, err := readDelegation(ctx, s.pool, proposal.ID); !errors.Is(err, ErrIneligible) {
				t.Fatal("invalid stored delegation review accepted", err)
			}
		}
		// Test the original approval on its source schema. The current
		// withdrawal path below requires a schema 53 typed reservation.
		if _, err := s.pool.Exec(ctx, "UPDATE oidc_application_enablements SET activation_id=gen_random_uuid()"); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadApprovedAPI(ctx, s.pool, org, client.ClientID, r.ID); !errors.Is(err, ErrIneligible) {
			t.Fatal("original approval survived re-enrollment", err)
		}
		return
	}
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
	get(consumerAdmin, org, nil)
	if _, err := ReadApprovedAPI(ctx, s.pool, org, client.ClientID, r.ID); err != nil {
		t.Fatal("redirect edit withdrew approval", err)
	}
}

// Check the actual stored inputs, then simulate the untagged schema 52 rows
// without changing any decision revisions. The target has the same owner as
// the source, so its lifecycle snapshot is identical.
func installOriginalReviews(t *testing.T, s *Store, view APIAccessReview, d APIDelegation) APIAccessReview {
	t.Helper()
	ctx := t.Context()
	p, err := readAPIPolicy(ctx, s.pool, view.OrganizationID, view.ClientID, view.ResourceID)
	if err != nil {
		t.Fatal(err)
	}
	var api, app, org, target string
	if err := s.pool.QueryRow(ctx, "SELECT resource_id::text,client_id::text,organization_id::text,target_id::text FROM oauth_api_decisions JOIN oauth_api_delegations USING (organization_id,client_id) WHERE authority='consumer' AND id=$1 AND resource_id=source_id", ParseKey[APIDelegation](d.ID)).Scan(&api, &app, &org, &target); err != nil {
		t.Fatal(err)
	}
	resource := reviewKey("resource", api, p.resourceRevision, p.resourceLifecycle, app, p.clientRevision, p.clientLifecycle)
	client := reviewKey("client", resource, p.resource.Revision)
	consumer := reviewKey("consumer", client, p.client.Revision, org, p.consumerLifecycle, p.activation)
	if p.resource.Reviewed != resource || p.client.Reviewed != client || p.consumer.Reviewed != consumer || view.Review != reviewKey("access", consumer, p.consumer.Revision, p.enrolled, p.clientEdit, p.resourceEdit, p.resource.Revision, p.client.Revision) {
		t.Fatal("approval did not bind the native UUIDs and revisions")
	}
	resource = reviewHash(legacyReviewID(p.apiID), p.resourceRevision, p.resourceLifecycle, legacyReviewID(p.applicationID), p.clientRevision, p.clientLifecycle)
	client = reviewHash(resource, p.resource.Revision)
	consumer = reviewHash(client, p.client.Revision, legacyReviewID(*p.consumerID), p.consumerLifecycle, p.activation)
	for authority, key := range map[string]string{"resource": resource, "client": client, "consumer": consumer} {
		result, err := s.pool.Exec(ctx, "UPDATE oauth_api_decisions SET reviewed=$1 WHERE authority=$2 AND resource_id=$3 AND client_id=$4", key, authority, p.apiID, p.applicationID)
		if err != nil || result.RowsAffected() != 1 {
			t.Fatal(authority, err)
		}
	}
	old := reviewHash(p.consumer.Revision, legacyReviewID(keyOf[APIResource](d.TargetID)), d.Target.Revision, p.resourceLifecycle)
	current := reviewKey("delegation", p.consumer.Revision, target, d.Target.Revision, p.resourceLifecycle)
	result, err := s.pool.Exec(ctx, "UPDATE oauth_api_delegations SET reviewed=$1 WHERE id=$2 AND reviewed=$3", old, ParseKey[APIDelegation](d.ID), current)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatal("delegation did not bind the target UUID", err)
	}
	view.Review = reviewHash(consumer, p.consumer.Revision, p.enrolled)
	return view
}
