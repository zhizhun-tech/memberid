//go:build integration

package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestAdministratorActorScopeAndRevocation(t *testing.T) {
	s := testStore(t)
	org, err := s.CreateOrganization(t.Context(), OperatorPrincipal(), "Administrator scope")
	if err != nil {
		t.Fatal(err)
	}
	local, factor := administratorMember(t, s, org.ID, 1)
	platform, platformFactor := administratorMember(t, s, s.SystemOrganizationID(), 2)

	localActor, platformActor := administratorActor(t, s, local, factor), administratorActor(t, s, platform, platformFactor)
	if localActor.Platform || !platformActor.Platform {
		t.Fatal("incorrect administrator scope")
	}
	name := "Renamed organization"
	change := ManagementChange{DisplayName: &name}
	if _, err = NewManagementService(s, nil, nil, 90*24*time.Hour).Manage(t.Context(), localActor.Principal(), "organization.update", org.ID, "", change); err != nil {
		t.Fatal("own organization update", err)
	}
	localActor.Platform = true
	localActor.OrganizationID = s.SystemOrganizationID()
	if _, err = NewManagementService(s, nil, nil, 90*24*time.Hour).Manage(t.Context(), localActor.Principal(), "organization.update", s.SystemOrganizationID(), "", change); !errors.Is(err, ErrForbidden) {
		t.Fatal("actor fields bypassed stored scope", err)
	}
	if _, err = NewManagementService(s, nil, nil, 90*24*time.Hour).Manage(t.Context(), localActor.Principal(), "organization.create", "", "", change); !errors.Is(err, ErrForbidden) {
		t.Fatal("organization administrator created an organization", err)
	}
	if err = NewManagementService(s, nil, nil, 90*24*time.Hour).SetAdministrator(t.Context(), localActor.Principal(), s.SystemOrganizationID(), platform.ID, false); !errors.Is(err, ErrForbidden) {
		t.Fatal("organization administrator changed platform access", err)
	}
	if _, err = NewManagementService(s, nil, nil, 90*24*time.Hour).Manage(t.Context(), platformActor.Principal(), "organization.update", org.ID, "", change); err != nil {
		t.Fatal("platform organization update", err)
	}
	events, err := s.ManagementEvents(t.Context(), org.ID, "", 0)
	if err != nil || len(events) != 3 || events[0].Actor != platform.ID || events[1].Actor != local.ID {
		t.Fatal("atomic actor attribution", events, err)
	}
	if _, err = s.pool.Exec(t.Context(), "UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE id=$1", localActor.GrantID); err != nil {
		t.Fatal(err)
	}
	if _, err = NewManagementService(s, nil, nil, 90*24*time.Hour).Manage(t.Context(), localActor.Principal(), "organization.update", org.ID, "", change); !errors.Is(err, ErrForbidden) {
		t.Fatal("revoked grant retained access", err)
	}
}

func TestMemberAuditDoesNotInvertProviderLockOrder(t *testing.T) {
	s := testStore(t)
	m, _ := administratorMember(t, s, s.SystemOrganizationID(), 1)
	provider, err := s.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Rollback(t.Context())
	if _, err = provider.Exec(t.Context(), "SELECT resource_id(id,'org') FROM organizations WHERE id=resource_uuid($1,'org') FOR UPDATE", s.SystemOrganizationID()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	name := "Renamed administrator"
	if _, err = s.UpdateMember(ctx, OperatorPrincipal(), s.SystemOrganizationID(), m.ID, MemberChange{DisplayName: &name}); err != nil {
		t.Fatal("Member audit waited on provider's organization lock", err)
	}
}

func TestMemberRenameDoesNotReadAdministratorAssignments(t *testing.T) {
	s := testStore(t)
	org := s.SystemOrganizationID()
	m, _ := administratorMember(t, s, org, 1)
	tx, err := s.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err := tx.Exec(t.Context(), "LOCK TABLE administrators IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	name := "Renamed administrator"
	if _, err := s.UpdateMember(ctx, OperatorPrincipal(), org, m.ID, MemberChange{DisplayName: &name}); err != nil {
		t.Fatal("display-name update waited on administrator assignments", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}

	blocked, rejectedName := true, "Rejected rename"
	_, err = s.UpdateMember(t.Context(), OperatorPrincipal(), org, m.ID, MemberChange{DisplayName: &rejectedName, ManualBlocked: &blocked})
	if !errors.Is(err, ErrLastAdministrator) {
		t.Fatal("combined update should preserve the last administrator", err)
	}
	current, err := s.Member(t.Context(), ParseKey[Organization](org), ParseKey[Member](m.ID))
	if err != nil || current.DisplayName != name || current.Status != m.Status {
		t.Fatal("rejected update changed the Member", current, err)
	}
	events, err := s.ManagementEvents(t.Context(), org, m.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	var updates int
	for _, event := range events {
		if event.Action == "member.update" {
			updates++
			if event.Snapshot.TargetName != name {
				t.Fatal("incorrect audited name", event.Snapshot.TargetName)
			}
		}
	}
	if updates != 1 {
		t.Fatalf("got %d committed Member updates, want one", updates)
	}
}

func administratorMember(t *testing.T, s *Store, org string, n int) (Member, Factor) {
	t.Helper()
	m, e := s.CreateMember(t.Context(), OperatorPrincipal(), org, fmt.Sprintf("Administrator %d", n))
	if e != nil {
		t.Fatal(e)
	}
	f, e := s.EnsureFactor(t.Context(), "phone", "", fmt.Sprintf("+861990000%04d", n))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.BindFactor(t.Context(), OperatorPrincipal(), org, m.ID, f.ID); e != nil {
		t.Fatal(e)
	}
	if e = s.SetAdministrator(t.Context(), OperatorPrincipal(), org, m.ID, true); e != nil {
		t.Fatal(e)
	}
	return m, f
}

func TestSystemOrganizationAndAdministratorGuards(t *testing.T) {
	s := testStore(t)
	if !ValidID(s.SystemOrganizationID(), OrganizationKind) || s.SystemOrganizationID() == s.RootMemberID() || !ValidID(s.RootMemberID(), MemberKind) {
		t.Fatal("invalid reserved ID boundary")
	}
	if _, e := s.Organization(t.Context(), ParseKey[Organization](s.SystemOrganizationID())); e != nil {
		t.Fatal(e)
	}
	ordinary, err := s.CreateOrganization(t.Context(), OperatorPrincipal(), "Reserved")
	if err != nil || ordinary.ID == s.SystemOrganizationID() {
		t.Fatal("ordinary creation claimed the system organization ID", err)
	}
	account, err := s.CreateMember(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), "Reserved")
	if err != nil || account.ID == s.RootMemberID() {
		t.Fatal("ordinary creation claimed the root Member ID", err)
	}
	disabled := "disabled"
	if _, e := s.UpdateOrganization(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), OrganizationChange{Status: &disabled}); !errors.Is(e, ErrForbidden) {
		t.Fatal(e)
	}
	m, f := administratorMember(t, s, s.SystemOrganizationID(), 1)
	if e := s.SetAdministrator(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), m.ID, false); !errors.Is(e, ErrLastAdministrator) {
		t.Fatal(e)
	}
	if _, e := s.SetManualBlock(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), m.ID, true); !errors.Is(e, ErrLastAdministrator) {
		t.Fatal(e)
	}
	if e := s.RevokeBinding(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), m.ID, f.ID); !errors.Is(e, ErrLastAdministrator) {
		t.Fatal(e)
	}
	blocked := true
	if _, _, e := s.UpdateMemberOnce(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), m.ID, "00000000-0000-4000-8000-000000000001", MemberChange{ManualBlocked: &blocked}); !errors.Is(e, ErrLastAdministrator) {
		t.Fatal(e)
	}
	if _, e := s.SetExternalDeparture(t.Context(), s.SystemOrganizationID(), m.ID, true); e != nil {
		t.Fatal("departure must remain authoritative", e)
	}
	if _, e := s.SetExternalDeparture(t.Context(), s.SystemOrganizationID(), m.ID, false); e != nil {
		t.Fatal(e)
	}
	other, _ := administratorMember(t, s, s.SystemOrganizationID(), 2)
	results := make(chan error, 2)
	for _, id := range []string{m.ID, other.ID} {
		go func() {
			results <- s.SetAdministrator(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), id, false)
		}()
	}
	accepted, rejected := 0, 0
	for range 2 {
		e := <-results
		if e == nil {
			accepted++
		} else if errors.Is(e, ErrLastAdministrator) {
			rejected++
		} else {
			t.Fatal(e)
		}
	}
	if accepted != 1 || rejected != 1 {
		t.Fatalf("concurrent removals: %d/%d", accepted, rejected)
	}
	var count int
	if e := s.pool.QueryRow(t.Context(), "SELECT count(*) FROM management_events WHERE action='administrator.update'").Scan(&count); e != nil || count != 3 {
		t.Fatal("rejected changes must not create success events", count, e)
	}
}

func TestConcurrentAdministratorRevocationAndMemberBlock(t *testing.T) {
	s := testStore(t)
	ctx, operator := t.Context(), OperatorPrincipal()
	org, err := s.CreateOrganization(ctx, operator, "Administrator availability")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := administratorMember(t, s, org.ID, 1)
	b, _ := administratorMember(t, s, org.ID, 2)

	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(2)
	revoked, blocked := make(chan error, 1), make(chan error, 1)
	go func() {
		ready.Done()
		<-start
		revoked <- s.SetAdministrator(ctx, operator, org.ID, a.ID, false)
	}()
	go func() {
		ready.Done()
		<-start
		_, err := s.SetManualBlock(ctx, operator, org.ID, b.ID, true)
		blocked <- err
	}()
	ready.Wait()
	close(start)
	revokeErr, blockErr := <-revoked, <-blocked

	var wantAvailable string
	switch {
	case revokeErr == nil && errors.Is(blockErr, ErrLastAdministrator):
		wantAvailable = b.ID
	case blockErr == nil && errors.Is(revokeErr, ErrLastAdministrator):
		wantAvailable = a.ID
	default:
		t.Fatalf("revoke = %v, block = %v; want one success and one last-administrator rejection", revokeErr, blockErr)
	}
	assigned, err := s.AdministratorIDs(ctx, org.ID)
	if err != nil || !slices.Contains(assigned, b.ID) || slices.Contains(assigned, a.ID) != (revokeErr != nil) {
		t.Fatalf("unexpected committed assignments %v after revoke result %v: %v", assigned, revokeErr, err)
	}
	current, err := s.Member(ctx, ParseKey[Organization](org.ID), ParseKey[Member](b.ID))
	if err != nil || slices.Contains(current.BlockSources, "manual") != (blockErr == nil) {
		t.Fatalf("unexpected committed block sources %v after block result %v: %v", current.BlockSources, blockErr, err)
	}
	available, err := s.EligibleMemberIDs(ctx, org.ID, assigned)
	if err != nil || !slices.Equal(available, []string{wantAvailable}) {
		t.Fatalf("available administrators = %v, want [%s]: %v", available, wantAvailable, err)
	}
}

func TestSystemOrganizationRejectsAutomaticDingTalkAdmission(t *testing.T) {
	s, apps, verifier, _ := verifierFixture(t)
	app, e := apps.Configure(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), DingTalkApplicationInput{CorpID: "example-corp", ClientID: "system-client", ClientSecret: "synthetic-system-secret"})
	if e != nil {
		t.Fatal(e)
	}
	proof := DingTalkLoginProof{verifier: verifier, application: app, authenticatedAt: verifier.now()}
	proof.member.UnionID = "system-union"
	proof.member.UserID = "system-employee"
	proof.member.DisplayName = "Uninvited employee"
	if _, e = admitLogin(t.Context(), verifier, proof); !errors.Is(e, ErrIneligible) {
		t.Fatal(e)
	}
	members, e := s.Members(t.Context(), s.SystemOrganizationID(), "", 50)
	if e != nil || len(members.Items) != 0 {
		t.Fatal("automatic admission created a system member", e)
	}
	m, e := s.CreateMember(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), "Explicit system member")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.PrepareSystemDingTalkAdmission(t.Context(), OperatorPrincipal(), m.ID, proof.member.UnionID); e != nil {
		t.Fatal(e)
	}
	if e = s.SetAdministrator(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), m.ID, true); !errors.Is(e, ErrIneligible) {
		t.Fatal("approval was treated as authentication", e)
	}
	if _, e = s.SetManualBlock(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), m.ID, true); e != nil {
		t.Fatal(e)
	}
	if _, e = admitLogin(t.Context(), verifier, proof); !errors.Is(e, ErrIneligible) {
		t.Fatal("approval bypassed block", e)
	}
	if _, e = s.SetManualBlock(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), m.ID, false); e != nil {
		t.Fatal(e)
	}
	if _, e = admitLogin(t.Context(), verifier, proof); e != nil {
		t.Fatal(e)
	}
	bound, e := s.Bindings(t.Context(), s.SystemOrganizationID(), m.ID)
	if e != nil || len(bound) != 1 || bound[0].FactorType != "dingtalk" {
		t.Fatal(bound, e)
	}
	ids, e := s.AdministratorIDs(t.Context(), s.SystemOrganizationID())
	if e != nil || len(ids) != 0 {
		t.Fatal("verified admission granted management", e)
	}
	if e = s.RevokeBinding(t.Context(), OperatorPrincipal(), s.SystemOrganizationID(), m.ID, bound[0].FactorID); e != nil {
		t.Fatal(e)
	}
	if e = s.PrepareSystemDingTalkAdmission(t.Context(), OperatorPrincipal(), m.ID, proof.member.UnionID); !errors.Is(e, ErrConflict) {
		t.Fatal("approval reused revoked slot", e)
	}
	if _, e = admitLogin(t.Context(), verifier, proof); !errors.Is(e, ErrConflict) {
		t.Fatal("revoked binding restored", e)
	}
}

func administratorActor(t *testing.T, s *Store, member Member, factor Factor) ManagementActor {
	t.Helper()
	bindings, err := s.Bindings(t.Context(), member.OrganizationID, member.ID)
	if err != nil || len(bindings) != 1 {
		t.Fatal(bindings, err)
	}
	data, err := json.Marshal(map[string]string{"memberId": member.ID, "organizationId": member.OrganizationID, "factorId": factor.ID, "bindingId": bindings[0].ID, "authTime": time.Now().UTC().Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	var sessionID, grantID string
	if err = s.pool.QueryRow(t.Context(), "INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at) VALUES(gen_random_uuid(),$1,jsonb_build_object('factor',jsonb_build_object('id',$2::text),'authenticatedAt',$3::jsonb->>'authTime'),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours') RETURNING id", member.ID, factor.ID, data).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	client, err := newResourceKey[OIDCApplication]()
	if err != nil {
		t.Fatal(err)
	}
	// The synthetic grant has no live client in the management fixture.
	if currentFormat == canonical {
		if _, err := s.pool.Exec(t.Context(), "INSERT INTO resource_ids(id,kind,retired) VALUES($1,'oidcApplication',true)", client); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.pool.QueryRow(t.Context(), "INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at) VALUES(gen_random_uuid(),$3,$1,$2,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours') RETURNING id", sessionID, data, client).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	actor, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Actor(t.Context(), member.ID, grantID)
	if err != nil {
		t.Fatal(err)
	}
	return actor
}
