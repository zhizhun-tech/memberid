//go:build integration

package identity

import (
	"errors"
	"strings"
	"testing"
)

func TestOrganizationSlugReservations(t *testing.T) {
	store := testStore(t)
	first, _ := organizationAndMember(t, store)
	second, _ := organizationAndMember(t, store)
	ctx := t.Context()
	if suffix, err := store.OrganizationLoginSuffix(ctx, first.ID); err != nil || suffix != first.ID {
		t.Fatal("missing permanent login suffix", suffix, err)
	}
	service := NewManagementService(store, nil, nil, 0)
	admins := map[string]Principal{}
	for n, org := range []string{first.ID, second.ID, store.SystemOrganizationID()} {
		m, f := administratorMember(t, store, org, n+1)
		admins[org] = administratorActor(t, store, m, f).Principal()
	}
	platform := admins[store.SystemOrganizationID()]
	assign := func(id, slug string) error { return service.ChangeOrganizationSlug(ctx, admins[id], id, "", slug) }
	former, factor := administratorMember(t, store, first.ID, 4)
	revoked := administratorActor(t, store, former, factor).Principal()
	if err := store.SetAdministrator(ctx, OperatorPrincipal(), first.ID, former.ID, false); err != nil {
		t.Fatal(err)
	}
	for _, principal := range []Principal{Principal{}, OperatorPrincipal(), revoked, admins[second.ID]} {
		if err := service.ChangeOrganizationSlug(ctx, principal, first.ID, "", "example"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("unauthorized first assignment: %v", err)
		}
	}
	for _, slug := range []string{"", "Kelvin", "SYSTEM", " example", "a--b", "a-", "-a", "a/b", "a_b", "团队", "system", strings.Repeat("a", 64),
		"0195b410-7c00-7a12-8b34-123456789abc", "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE", "00000000-0000-0000-0000-000000000000"} {
		if err := assign(first.ID, slug); !errors.Is(err, ErrInvalid) {
			t.Fatalf("assigned invalid slug %q: %v", slug, err)
		}
	}
	if _, err := store.pool.Exec(ctx, "INSERT INTO organization_login_slugs(slug,organization_id) VALUES('12345678-1234-1234-1234-123456789abc',$1)", ParseKey[Organization](first.ID)); err == nil || !strings.Contains(err.Error(), "organization_login_slugs_no_uuid") {
		t.Fatal("database did not enforce the UUID reservation", err)
	}
	if err := assign(store.SystemOrganizationID(), "example"); !errors.Is(err, ErrForbidden) {
		t.Fatal("system organization accepted an alias", err)
	}
	results := make(chan error, 2)
	for id, slug := range map[string]string{first.ID: "Example-2", second.ID: "EXAMPLE-2"} {
		go func() { results <- assign(id, slug) }()
	}
	var ok, conflicts int
	for range 2 {
		switch err := <-results; {
		case err == nil:
			ok++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if ok != 1 || conflicts != 1 {
		t.Fatalf("concurrent assignment returned %d successes and %d conflicts", ok, conflicts)
	}
	id, err := store.LoginOrganizationIDBySlug(ctx, "example-2")
	if err != nil || id != first.ID && id != second.ID {
		t.Fatal(id, err)
	}
	if err := service.ChangeOrganizationSlug(ctx, platform, id, "example-2", "00000000-0000-0000-0000-000000000000"); !errors.Is(err, ErrInvalid) {
		t.Fatal("renamed to a UUID", err)
	}
	if err := assign(id, "replacement"); !errors.Is(err, ErrConflict) {
		t.Fatal("existing organization acquired a second slug", err)
	}
	disabled := "disabled"
	var impact *AdministratorImpact
	if _, err := store.UpdateOrganization(ctx, OperatorPrincipal(), id, OrganizationChange{Status: &disabled}); !errors.As(err, &impact) || !impact.LosesLastAdministrator {
		t.Fatal("missing organization disablement preview", err)
	}
	if _, err := store.UpdateOrganization(ctx, OperatorPrincipal().WithImpactConfirmation(impact.Confirmation), id, OrganizationChange{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoginOrganizationIDBySlug(ctx, "example-2"); !errors.Is(err, ErrNotFound) {
		t.Fatal("disabled organization resolved", err)
	}
	other := first.ID
	if id == other {
		other = second.ID
	}
	if err := assign(other, "example-2"); !errors.Is(err, ErrConflict) {
		t.Fatal("disabled organization's slug was reused", err)
	}
	if err := service.ChangeOrganizationSlug(ctx, admins[id], id, "example-2", "new-team"); !errors.Is(err, ErrForbidden) {
		t.Fatal("owner renamed existing slug", err)
	}
	if err := assign(other, "occupied"); err != nil {
		t.Fatal(err)
	}
	rename := func(from, to string) error { return service.ChangeOrganizationSlug(ctx, platform, id, from, to) }
	if err := rename("example-2", "occupied"); !errors.Is(err, ErrConflict) {
		t.Fatal("occupied rename", err)
	}
	if err := rename("stale", "new-team"); !errors.Is(err, ErrConflict) {
		t.Fatal("stale rename", err)
	}
	if err := rename("Example-2", "NEW-team"); err != nil {
		t.Fatal(err)
	}
	if suffix, err := store.OrganizationLoginSuffix(ctx, id); err != nil || suffix != "new-team" {
		t.Fatal(suffix, err)
	}
	if err := service.ChangeOrganizationSlug(ctx, platform, other, "occupied", "example-2"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.LoginOrganizationIDBySlug(ctx, "example-2"); got != other || err != nil {
		t.Fatal(got, err)
	}
	events, err := store.ManagementEvents(ctx, id, "", 0)
	if err != nil || len(events) == 0 || events[0].Action != "organization.slug.update" || events[0].Actor != platform.memberID.String() {
		t.Fatal("missing rename audit", events, err)
	}
}

func TestConcurrentFirstOrganizationSlug(t *testing.T) {
	store := testStore(t)
	ctx := t.Context()
	service := NewManagementService(store, nil, nil, 0)
	org, member := organizationAndMember(t, store)
	local, localFactor := administratorMember(t, store, org.ID, 1)
	platform, platformFactor := administratorMember(t, store, store.SystemOrganizationID(), 2)
	owner := administratorActor(t, store, local, localFactor).Principal()
	admin := administratorActor(t, store, platform, platformFactor).Principal()
	sp := nameIDProvider(t, store, org.ID, "slug", "persistent")
	subject, err := allocateNameID(t, store, sp, member.ID)
	if err != nil {
		t.Fatal(err)
	}

	type attempt struct {
		slug string
		err  error
	}
	results := make(chan attempt, 2)
	for slug, caller := range map[string]Principal{"local": owner, "platform": admin} {
		go func() { results <- attempt{slug, service.ChangeOrganizationSlug(ctx, caller, org.ID, "", slug)} }()
	}
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, ErrConflict) {
		t.Fatalf("concurrent first assignments: %v, %v", winner.err, loser.err)
	}
	if id, err := store.LoginOrganizationIDBySlug(ctx, winner.slug); err != nil || id != org.ID {
		t.Fatal("winning alias changed organization", id, err)
	}
	if _, err := store.LoginOrganizationIDBySlug(ctx, loser.slug); !errors.Is(err, ErrNotFound) {
		t.Fatal("losing alias resolved", err)
	}
	if mapping, err := store.InspectSAMLNameID(ctx, OperatorPrincipal(), org.ID, sp.ID, member.ID); err != nil || mapping.Value != subject {
		t.Fatal("slug assignment changed the Member or its NameID", err)
	}
}
