//go:build integration

package identity

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAPIScopeSelectionReview(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	svc := NewManagementService(s, nil, nil, 0)
	owner, foreign := organizationAndMember(t, s)
	consumer, member := organizationAndMember(t, s)
	publisher, admin := groupAdmin(t, s, owner.ID, 41), groupAdmin(t, s, consumer.ID, 42)
	org := consumer.ID
	seedVerifiedDomain(t, s, owner.ID, "example.test")
	resource, err := svc.CreateAPIResource(ctx, publisher, owner.ID, apiTestIssuer, apiTestInput("https://reports.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := svc.CreateOIDCApplication(ctx, publisher, owner.ID, OIDCApplication{
		DisplayName: "Reports", RedirectURIs: []string{"https://app.example.test/cb"}, Audience: OIDCEnrollable,
	}, strings.Repeat("a", 64), OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(enabled bool) {
		t.Helper()
		if err := svc.SetOIDCEnablement(ctx, admin, org, client.ClientID, enabled); err != nil {
			t.Fatal(err)
		}
	}
	enroll(true)
	get := func(p Principal, id string) APIAccessReview {
		t.Helper()
		v, err := svc.APIAccess(ctx, p, id, client.ClientID, resource.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	review := func() APIAccessReview { return get(admin, org) }
	put := func(p Principal, v APIAccessReview, want error, decisions ...APIDecision) {
		t.Helper()
		err := svc.SetAPIAccess(ctx, p, v.OrganizationID, client.ClientID, resource.ID, APIAccessChange{v.Review, decisions})
		if !errors.Is(err, want) {
			t.Fatalf("save: got %v, want %v", err, want)
		}
	}
	names := []string{"publish", "read"}
	offer := APIDecision{Authority: "resource", Scopes: slices.Clone(names)}
	request := APIDecision{Authority: "client", Scopes: slices.Clone(names)}
	put(publisher, get(publisher, owner.ID), nil, offer, request)
	group := func(p Principal, id, name string) MemberGroup {
		t.Helper()
		g, err := svc.CreateGroup(ctx, p, id, name, "")
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	assigned := func(name string) MemberGroup {
		t.Helper()
		g := group(admin, org, name)
		g, err := svc.SetGroupMember(ctx, admin, org, g.ID, member.ID, g.Revision, true)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	foreignGroup := group(publisher, owner.ID, "Finance")
	left, right := assigned("Finance"), assigned("Reviewers")
	approve := func(selections ...APIScopeSelection) APIDecision {
		return APIDecision{Authority: "consumer", Scopes: slices.Clone(names), Selections: selections}
	}
	read := APIScopeSelection{Scope: "read", Mode: "all"}
	selected := func(members, groups []string) APIScopeSelection {
		return APIScopeSelection{"publish", "selected", members, groups}
	}
	closed := selected([]string{}, []string{})
	both := selected([]string{member.ID}, []string{left.ID, right.ID})
	start := review()
	put(admin, start, ErrInvalid, approve(read))
	put(admin, start, ErrInvalid, approve(read, read, closed))
	put(admin, start, ErrInvalid, approve(read, closed, APIScopeSelection{Scope: "other", Mode: "all"}))
	put(admin, start, ErrInvalid, approve(read, selected([]string{member.ID, member.ID}, []string{})))
	put(admin, start, ErrInvalid, approve(read, selected(nil, []string{})))
	put(admin, start, ErrNotFound, approve(read, selected([]string{foreign.ID}, []string{})))
	put(admin, start, ErrNotFound, approve(read, selected([]string{}, []string{foreignGroup.ID})))
	put(publisher, start, ErrForbidden, approve(read, both))
	if _, err := svc.APIAccess(ctx, publisher, org, client.ClientID, resource.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	preview := func(p Principal, id string, v APIAccessReview, d APIDecision, want error) APIScopePreview {
		t.Helper()
		result, err := svc.PreviewAPIAccess(ctx, p, org, client.ClientID, resource.ID, id, APIAccessChange{v.Review, []APIDecision{d}})
		if !errors.Is(err, want) {
			t.Fatalf("preview: got %v, want %v", err, want)
		}
		return result
	}
	preview(publisher, member.ID, start, approve(read, both), ErrForbidden)
	preview(admin, foreign.ID, start, approve(read, both), ErrNotFound)
	result := preview(admin, member.ID, start, approve(read, both), nil)
	if len(result.Before) != 0 || !result.Admitted || len(result.After) != 2 || !result.After[0].Direct || !slices.Equal(result.After[0].GroupIDs, both.GroupIDs) || !result.After[0].Eligible {
		t.Fatal(result)
	}
	put(admin, start, nil, approve(read, both))
	if other := get(publisher, owner.ID); len(other.SelectionNames) > 0 || slices.ContainsFunc(other.Decisions, func(d APIDecision) bool { return len(d.Selections) > 0 }) {
		t.Fatal("consumer selection disclosed")
	}
	active := review()
	put(admin, active, nil, approve()) // Older clients can retain an existing approval.
	if review().Review != active.Review {
		t.Fatal("unchanged approval was rewritten")
	}
	if _, err := svc.UpdateGroup(ctx, admin, org, left.ID, left.Revision, "Payments", ""); err != nil {
		t.Fatal(err)
	}
	if v := review(); v.SelectionNames[left.ID] != "Payments" || !sameScopeSelection(v.Decisions[0].selection("publish"), both) {
		t.Fatal("rename lost selection")
	}
	impact := func(lost int) GroupDetail {
		t.Helper()
		g, err := svc.Group(ctx, admin, org, left.ID, "", 10)
		if err != nil || len(g.Applications) != 1 || len(g.Applications[0].APIScopes) != 1 {
			t.Fatal(g, err)
		}
		item := g.Applications[0].APIScopes[0]
		if item.ResourceID != resource.ID || item.Scope != "publish" || item.LosingMembers != lost || g.ApplicationImpact == "" {
			t.Fatal(item)
		}
		return g
	}
	previous := impact(0)
	// Two reviewers change different lists from the same snapshot. Only one
	// edit can commit. The losing edit must not replace the other policy.
	results := make(chan error, 2)
	for _, choice := range []APIScopeSelection{closed, selected([]string{}, []string{left.ID})} {
		go func() {
			results <- svc.SetAPIAccess(ctx, admin, org, client.ClientID, resource.ID, APIAccessChange{active.Review, []APIDecision{approve(choice)}})
		}()
	}
	a, b := <-results, <-results
	if a != nil && b != nil || !errors.Is(a, ErrConflict) && !errors.Is(b, ErrConflict) {
		t.Fatal(a, b)
	}
	preview(admin, member.ID, active, approve(closed), ErrConflict)
	put(admin, review(), nil, approve(selected([]string{}, []string{left.ID})))
	last := impact(1)
	remove := func(g GroupDetail) error {
		return svc.DeleteGroup(ctx, admin, org, g.ID, g.Revision, g.MemberCount, g.ApplicationImpact)
	}
	if err := remove(previous); !errors.Is(err, ErrConflict) {
		t.Fatal("stale confirmation", err)
	}
	before := review()
	if err := remove(last); err != nil {
		t.Fatal(err)
	}
	assigned("Payments")
	put(admin, before, ErrConflict, approve(read))
	current := review()
	if !sameScopeSelection(current.Decisions[0].selection("publish"), closed) || current.Decisions[0].selection("read").Mode != "all" {
		t.Fatal("last deletion widened policy", current)
	}
	result = preview(admin, member.ID, current, approve(), nil)
	if result.After[0].Eligible || !result.After[1].Eligible {
		t.Fatal(result)
	}
	events, err := s.ManagementEvents(ctx, org, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"oauth.access.selection", "oauth.access.groupRemoved"} {
		if !slices.ContainsFunc(events, func(e ManagementEvent) bool {
			return e.Action == action && e.Actor != "" && strings.Contains(string(e.Changes), "publish") &&
				(action == "oauth.access.selection" && strings.Contains(string(e.Previous), member.ID) || action == "oauth.access.groupRemoved" && strings.Contains(string(e.Changes), left.ID))
		}) {
			t.Fatal("missing history", action)
		}
	}
	put(admin, current, nil, APIDecision{Authority: "consumer", Scopes: []string{"read"}})
	put(admin, review(), ErrInvalid, approve())
	put(admin, review(), nil, approve(selected([]string{}, []string{right.ID})))
	old := review()
	enroll(false)
	enroll(true)
	put(admin, old, ErrConflict, approve())
	fresh := review()
	if len(fresh.SelectionNames) != 0 || len(fresh.Decisions[0].Selections) != 0 {
		t.Fatal("stale choices exposed")
	}
	put(admin, fresh, ErrInvalid, approve())
	put(admin, fresh, nil, approve(read, closed))
}

func TestAPIScopeSelectionDeparture(t *testing.T) {
	ctx := t.Context()
	s, apps, dir, _, app, m := reconciliationFixture(t)
	org := m.OrganizationID
	svc := NewManagementService(s, apps, nil, time.Hour)
	admin := groupAdmin(t, s, org, 46)
	seedVerifiedDomain(t, s, org, "example.test")
	api, err := svc.CreateAPIResource(ctx, admin, org, apiTestIssuer, apiTestInput("https://reports.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := svc.CreateOIDCApplication(ctx, admin, org, OIDCApplication{
		DisplayName: "Reports", RedirectURIs: []string{"https://app.example.test/cb"}, Audience: OIDCEnrollable,
	}, strings.Repeat("a", 64), OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	get := func() APIAccessReview {
		t.Helper()
		view, err := svc.APIAccess(ctx, admin, org, client.ClientID, api.ID)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	direct := APIScopeSelection{"read", "selected", []string{m.ID}, []string{}}
	approve := APIDecision{Authority: "consumer", Scopes: []string{"read"}, Selections: []APIScopeSelection{direct}}
	save := func(v APIAccessReview, want error, edits ...APIDecision) {
		t.Helper()
		err := svc.SetAPIAccess(ctx, admin, org, client.ClientID, api.ID, APIAccessChange{v.Review, edits})
		if !errors.Is(err, want) {
			t.Fatalf("save: got %v, want %v", err, want)
		}
	}
	save(get(), nil, APIDecision{Authority: "resource", Scopes: []string{"read"}}, APIDecision{Authority: "client", Scopes: []string{"read"}}, approve)
	before := get()
	check := func(blocked, admitted, assigned bool) {
		t.Helper()
		change := APIAccessChange{get().Review, []APIDecision{{Authority: "consumer", Scopes: []string{"read"}}}}
		p, err := svc.PreviewAPIAccess(ctx, admin, org, client.ClientID, api.ID, m.ID, change)
		if err != nil || p.Blocked != blocked || p.Admitted != admitted || len(p.After) != 1 || p.After[0].Direct != assigned ||
			p.After[0].Eligible != (!blocked && admitted && assigned) {
			t.Fatal(p, err)
		}
	}
	for _, blocked := range []bool{true, false} {
		if _, err := s.SetManualBlock(ctx, OperatorPrincipal(), org, m.ID, blocked); err != nil {
			t.Fatal(err)
		}
		check(blocked, true, true)
	}
	policy, err := svc.ApplicationAdmission(ctx, admin, "oidc", org, client.ClientID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplicationAdmission(ctx, admin, "oidc", org, client.ClientID, &AdmissionChange{
		Revision: policy.Revision, ActivationID: policy.ActivationID, Mode: "selected", MemberIDs: []string{}, GroupIDs: []string{},
	}); err != nil {
		t.Fatal(err)
	}
	check(false, false, true)
	if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, "departure", "user_leave_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	check(true, false, false)
	save(before, ErrConflict, approve)
	save(get(), ErrNotFound, approve)
	for _, selection := range []APIScopeSelection{
		{Scope: "read", Mode: "all"},
		{"read", "selected", []string{}, []string{}},
	} {
		save(get(), nil, APIDecision{Authority: "consumer", Scopes: []string{"read"}, Selections: []APIScopeSelection{selection}})
	}
	state, err := svc.MemberLifecycle(ctx, admin, org, m.ID)
	if err != nil || len(state.APIScopes) != 0 || state.SkippedAPIScopes != 1 {
		t.Fatal("replaced policy retained a former choice", err)
	}
	if _, err := dir.Reconcile(ctx, org); err != nil {
		t.Fatal(err)
	}
	change := LifecycleChange{Action: "rehire"}
	review, err := svc.ChangeLifecycle(ctx, admin, org, m.ID, change, false)
	if err != nil {
		t.Fatal(err)
	}
	change.Confirmation = review.Confirmation
	if _, err := svc.ChangeLifecycle(ctx, admin, org, m.ID, change, true); err != nil {
		t.Fatal(err)
	}
	check(false, false, false)
	save(before, ErrConflict, approve)
	save(get(), nil, approve)
	check(false, false, true)
}

func TestAPIScopeCorrectionRechecksApprovals(t *testing.T) {
	ctx := t.Context()
	s, apps, dir, _, app, m := reconciliationFixture(t)
	org := m.OrganizationID
	svc := NewManagementService(s, apps, nil, time.Hour)
	owner, _ := organizationAndMember(t, s)
	admin, publisher := groupAdmin(t, s, org, 43), groupAdmin(t, s, owner.ID, 44)
	seedVerifiedDomain(t, s, owner.ID, "example.test")
	api, err := svc.CreateAPIResource(ctx, publisher, owner.ID, apiTestIssuer, apiTestInput("https://reports.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := svc.CreateOIDCApplication(ctx, publisher, owner.ID, OIDCApplication{
		DisplayName: "Reports", RedirectURIs: []string{"https://app.example.test/cb"}, Audience: OIDCEnrollable,
	}, strings.Repeat("a", 64), OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(enabled bool) {
		t.Helper()
		if err := svc.SetOIDCEnablement(ctx, admin, org, client.ClientID, enabled); err != nil {
			t.Fatal(err)
		}
	}
	enroll(true)
	save := func(p Principal, id string, edits ...APIDecision) {
		t.Helper()
		view, err := svc.APIAccess(ctx, p, id, client.ClientID, api.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.SetAPIAccess(ctx, p, id, client.ClientID, api.ID, APIAccessChange{view.Review, edits}); err != nil {
			t.Fatal(err)
		}
	}
	both := []string{"publish", "read"}
	offer, request := APIDecision{Authority: "resource", Scopes: both}, APIDecision{Authority: "client", Scopes: both}
	save(publisher, owner.ID, offer, request)
	approve := APIDecision{Authority: "consumer", Scopes: both, Selections: []APIScopeSelection{
		{"publish", "selected", []string{m.ID}, []string{}}, {"read", "selected", []string{m.ID}, []string{}},
	}}
	save(admin, org, approve)
	if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, "departure", "user_leave_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Reconcile(ctx, org); err != nil {
		t.Fatal(err)
	}
	choices := func(skipped int) []RecoveryAPIScope {
		t.Helper()
		state, err := svc.MemberLifecycle(ctx, admin, org, m.ID)
		if err != nil || state.SkippedAPIScopes != skipped || len(state.APIScopes) != 2-skipped {
			t.Fatal(state, err)
		}
		return state.APIScopes
	}
	change := LifecycleChange{Action: "correct", GroupIDs: []string{}, ClientIDs: []string{}}
	apply := func(input LifecycleChange, want error) string {
		t.Helper()
		review, err := svc.ChangeLifecycle(ctx, admin, org, m.ID, input, input.Confirmation != "")
		if !errors.Is(err, want) {
			t.Fatalf("correction: got %v, want %v", err, want)
		}
		return review.Confirmation
	}
	selectBoth := func() {
		t.Helper()
		change.APIScopeReviews, change.Confirmation = nil, ""
		for _, choice := range choices(0) {
			change.APIScopeReviews = append(change.APIScopeReviews, choice.Review)
		}
		change.Confirmation = apply(change, nil)
	}
	selectBoth()
	// A list edit invalidates the preview, but adding a different path
	// does not withdraw the approval or end the restricted policy.
	group, err := svc.CreateGroup(ctx, admin, org, "Readers", "")
	if err != nil {
		t.Fatal(err)
	}
	save(admin, org, APIDecision{Authority: "consumer", Scopes: both, Selections: []APIScopeSelection{
		{"read", "selected", []string{}, []string{group.ID}},
	}})
	apply(change, ErrConflict)
	selectBoth()
	save(publisher, owner.ID, APIDecision{Authority: "resource", Scopes: []string{"read"}})
	save(publisher, owner.ID, offer, request)
	approve.Selections = []APIScopeSelection{{"publish", "selected", []string{}, []string{}}}
	save(admin, org, approve)
	apply(change, ErrConflict)
	surviving := choices(1)[0]
	if surviving.Scope != "read" {
		t.Fatal("withdrawn choice recovered")
	}
	change.Confirmation = ""
	change.APIScopeReviews = []string{surviving.Review, surviving.Review}
	apply(change, ErrInvalid)
	change.APIScopeReviews = change.APIScopeReviews[:1]
	change.Confirmation = apply(change, nil)
	enroll(false)
	enroll(true)
	choices(2)
	approve.Selections = append(approve.Selections, APIScopeSelection{"read", "selected", []string{}, []string{}})
	save(admin, org, approve)
	apply(change, ErrConflict)
	choices(2)
	change.APIScopeReviews, change.Confirmation = nil, ""
	change.Confirmation = apply(change, nil)
	apply(change, nil)
	apply(change, ErrConflict)
}
