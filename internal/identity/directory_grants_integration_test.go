//go:build integration

package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func directoryRegistration(t *testing.T, store *Store, owner string) (string, string) {
	t.Helper()
	verifier := strings.Repeat("a", 64)
	app, err := store.CreateOIDCClient(t.Context(), OperatorPrincipal(), OIDCClientRegistration{
		DisplayName: "Directory reader", OwnerOrganizationID: owner, Published: true,
		Client: OIDCClient{SubjectKind: "member", ClientCredentials: true, SecretSHA256: verifier},
	}, OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	return app.ClientID, verifier
}

func TestDirectoryCapabilityContinuity(t *testing.T) {
	ctx := t.Context()
	store := testStore(t)
	org, person := organizationAndMember(t, store)
	boundPhone(t, store, org.ID, person.ID, "+12025550144")
	member, factor := administratorMember(t, store, org.ID, 1)
	actor := administratorActor(t, store, member, factor).Principal()
	client, verifier := directoryRegistration(t, store, org.ID)
	issuer, management := store, store
	if identityURL, managementURL := testdb.RuntimeRoles(t, store.pool.Config().ConnString(), store.pool); identityURL != "" {
		var err error
		issuer, err = Open(ctx, identityURL)
		if err != nil {
			t.Fatal(err)
		}
		defer issuer.Close()
		management, err = Open(ctx, managementURL)
		if err != nil {
			t.Fatal(err)
		}
		defer management.Close()
	}
	service := NewManagementService(management, nil, nil, 0)
	initial, err := service.SetMemberDirectoryRead(ctx, actor, org.ID, client, true)
	if err != nil {
		t.Fatal(err)
	}
	issue := func() Principal {
		t.Helper()
		var token string
		if err := store.pool.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&token); err != nil {
			t.Fatal(err)
		}
		if err := issuer.IssueApplicationToken(ctx, initial.ID, client, ClientProof{SecretHash: verifier}, token, time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		p, target, err := management.VerifyApplicationToken(ctx, initial.ID, token, client)
		if err != nil || target != org.ID {
			t.Fatal("issuance", err)
		}
		return p
	}
	change := func(access MemberAccess) {
		t.Helper()
		err := pgx.BeginFunc(ctx, management.pool, func(tx pgx.Tx) error {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
			current, err := scanApplicationIdentity(tx.QueryRow(ctx, applicationIdentityColumns+" FROM management_application_identities i WHERE id=$1", initial.ID))
			if err != nil {
				return err
			}
			next := current.capabilities()
			next.Members = access
			return writeDirectoryCapabilities(ctx, tx, current, next)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(p Principal, lookup, read error) {
		t.Helper()
		got, err := service.DirectoryMember(ctx, p, org.ID, person.ID)
		if !errors.Is(err, lookup) || err == nil && got.MemberID != person.ID {
			t.Fatal("lookup", err)
		}
		_, err = service.SearchDirectoryMembers(ctx, p, org.ID, "", "", 10)
		if !errors.Is(err, read) {
			t.Fatal("search", err)
		}
		ids, err := service.EligibleMemberIDs(ctx, p, org.ID, []string{person.ID})
		if !errors.Is(err, read) || err == nil && (len(ids) != 1 || ids[0] != person.ID) {
			t.Fatal("eligibility", err)
		}
	}
	full := issue()
	change(MemberAccessRead)
	check(full, nil, nil)
	change(MemberAccessLookup)
	check(full, nil, ErrForbidden)
	narrow := issue()
	change(MemberAccessRead)
	check(narrow, nil, ErrForbidden)
	check(full, nil, ErrForbidden)
	fresh := issue()
	check(fresh, nil, nil)
	if _, err := service.SetGroupDirectoryRead(ctx, actor, org.ID, client, true); err != nil {
		t.Fatal(err)
	}
	combined := issue()
	if _, err := service.SetApplicationAdministrator(ctx, actor, org.ID, client, true); err != nil {
		t.Fatal(err)
	}
	// An existing directory token cannot inherit the new administrator role.
	if _, err := service.MemberRecord(ctx, combined, org.ID, person.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	check(combined, nil, nil)
	admin := issue()
	change(MemberAccessNone)
	check(fresh, ErrManagementSession, ErrManagementSession)
	check(combined, ErrForbidden, ErrForbidden)
	if _, err := service.SearchDirectoryGroups(ctx, combined, org.ID, "", "", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := service.MemberRecord(ctx, admin, org.ID, person.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.EligibleMemberIDs(ctx, admin, org.ID, []string{person.ID}); err != nil {
		t.Fatal(err)
	}
	change(MemberAccessRead)
	check(combined, ErrForbidden, ErrForbidden)
	check(fresh, ErrManagementSession, ErrManagementSession)
	restored := issue()
	check(restored, nil, nil)
	for _, status := range []string{"disabled", "enabled"} {
		op := OperatorPrincipal()
		if status == "disabled" {
			_, err := store.UpdateOrganization(ctx, op, org.ID, OrganizationChange{Status: &status})
			var impact *AdministratorImpact
			if !errors.As(err, &impact) {
				t.Fatal("missing impact review", err)
			}
			op = op.WithImpactConfirmation(impact.Confirmation)
		}
		if _, err := store.UpdateOrganization(ctx, op, org.ID, OrganizationChange{Status: &status}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := management.VerifyApplicationToken(ctx, initial.ID, restored.tokenID, client); !errors.Is(err, ErrManagementSession) {
			t.Fatal("disabled token revived", err)
		}
	}
	check(issue(), nil, nil)
}

func TestDirectoryConcurrentWithdrawal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	store := testStore(t)
	owner, _ := organizationAndMember(t, store)
	org, _ := organizationAndMember(t, store)
	member, factor := administratorMember(t, store, org.ID, 1)
	admin := administratorActor(t, store, member, factor).Principal()
	client, verifier := directoryRegistration(t, store, owner.ID)
	service := NewManagementService(store, nil, nil, 0)
	for range 4 {
		if err := service.SetOIDCEnablement(ctx, admin, org.ID, client, true); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AssignedApplicationIdentity(ctx, client, org.ID); !errors.Is(err, ErrNotFound) {
			t.Fatal("enrollment revived an earlier grant", err)
		}
		assignment, err := service.SetMemberDirectoryRead(ctx, admin, org.ID, client, true)
		if err != nil {
			t.Fatal(err)
		}
		var token, directoryToken string
		if err := store.pool.QueryRow(ctx, "SELECT gen_random_uuid()::text,gen_random_uuid()::text").Scan(&token, &directoryToken); err != nil {
			t.Fatal(err)
		}
		issued := make(chan error, 2)
		go func() {
			issued <- store.IssueApplicationToken(ctx, assignment.ID, client, ClientProof{SecretHash: verifier}, token, time.Now().Add(time.Minute))
		}()
		go func() {
			issued <- store.IssueSCIMToken(ctx, assignment, ClientProof{SecretHash: verifier}, directoryToken, time.Now().Add(time.Minute), []string{SCIMMemberRead})
		}()
		if err := service.SetOIDCEnablement(ctx, admin, org.ID, client, false); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := <-issued; err != nil && !errors.Is(err, ErrIneligible) {
				t.Fatal(err)
			}
		}
		if _, err := SCIMTokenAccess(ctx, store.pool, assignment.ID, directoryToken, client); !errors.Is(err, ErrInvalidSCIMToken) {
			t.Fatal("SCIM token usable after withdrawal", err)
		}
		if _, _, err := store.VerifyApplicationToken(ctx, assignment.ID, token, client); !errors.Is(err, ErrManagementSession) {
			t.Fatal("issued token usable after withdrawal", err)
		}
	}
}

func TestDirectoryProviderAssignmentIsIndependent(t *testing.T) {
	f := newProvisioningFixture(t)
	ctx, store := t.Context(), f.service.store
	org := f.app.OrganizationID
	client, verifier := directoryRegistration(t, store, org)
	assignment, err := f.service.SetMemberDirectoryRead(ctx, f.actor, org, client, true)
	if err != nil {
		t.Fatal(err)
	}
	issue := func() Principal {
		t.Helper()
		var id string
		if err := store.pool.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := store.IssueApplicationToken(ctx, assignment.ID, client, ClientProof{SecretHash: verifier}, id, time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		p, _, err := store.VerifyApplicationToken(ctx, assignment.ID, id, client)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	read := issue()
	access := "search"
	if _, err := f.service.DirectoryAccess(ctx, f.actor, org, client, f.app.ProviderID, &access); err != nil {
		t.Fatal(err)
	}
	both := issue()
	if _, err := f.service.DirectorySources(ctx, read, org, ""); !errors.Is(err, ErrForbidden) {
		t.Fatal("provider authority leaked to old token", err)
	}
	if _, err := f.service.SearchDirectoryMembers(ctx, read, org, "", "", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.SetMemberDirectoryRead(ctx, f.actor, org, client, false); err != nil {
		t.Fatal(err)
	}
	if sources, err := f.service.DirectorySources(ctx, both, org, ""); err != nil || len(sources) != 1 || sources[0].CanProvision {
		t.Fatal("direct provider access changed", err)
	}
	if _, err := f.service.SearchDirectoryMembers(ctx, both, org, "", "", 10); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
}

func TestDirectoryReviewConcurrentWithdrawal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	store := testStore(t)
	owner, _ := organizationAndMember(t, store)
	org, _ := organizationAndMember(t, store)
	member, factor := administratorMember(t, store, org.ID, 1)
	admin := administratorActor(t, store, member, factor).Principal()
	service := NewManagementService(store, nil, nil, 0)
	for range 4 {
		client, _ := directoryRegistration(t, store, owner.ID)
		evidence := DirectoryPreflightPair{OrganizationID: org.ID, ClientID: client, OwnerOrganizationID: owner.ID,
			MemberRead: DirectoryDisposition{Status: "pendingReview", Reason: "notEnrolled"}}
		if _, err := store.pool.Exec(ctx, `WITH history AS (
   INSERT INTO directory_grant_migrations(organization_id,client_id,source_version,snapshot,pending_review) VALUES ($1,$2,58,$3,true)
  ) INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision,directory_revision)
  VALUES(gen_random_uuid(),$1,$2,false,1,1)`, org.ID, client, evidence); err != nil {
			t.Fatal(err)
		}
		if err := service.SetOIDCEnablement(ctx, admin, org.ID, client, true); err != nil {
			t.Fatal(err)
		}
		before, err := service.DirectoryGrant(ctx, admin, org.ID, client)
		if err != nil {
			t.Fatal(err)
		}
		approval := make(chan error, 1)
		read := MemberAccessRead
		decision := DirectoryMigrationDecision{ExpectedRevision: &before.Revision, Decision: "grant", MemberAccess: &read}
		go func() {
			_, err := service.ResolveDirectoryGrantMigration(ctx, admin, org.ID, client, decision)
			approval <- err
		}()
		if err := service.SetOIDCEnablement(ctx, admin, org.ID, client, false); err != nil {
			t.Fatal(err)
		}
		err = <-approval
		if err != nil && !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
		var pending, active, audited bool
		if err := store.pool.QueryRow(ctx, `SELECT pending_review,member_lookup_grant IS NOT NULL OR member_enumeration_grant IS NOT NULL,
    EXISTS(SELECT FROM management_events WHERE action='oidc.application.directoryGrant.grant' AND target_uuid=$2)
   FROM directory_grant_migrations JOIN management_application_identities USING(organization_id,client_id)
   WHERE organization_id=$1 AND client_id=$2`, org.ID, client).Scan(&pending, &active, &audited); err != nil {
			t.Fatal(err)
		}
		if active || pending != (err != nil) || audited != (err == nil) {
			t.Fatal("withdrawal left a partial decision", err)
		}
		if err := service.SetOIDCEnablement(ctx, admin, org.ID, client, true); err != nil {
			t.Fatal(err)
		}
		if _, err := service.ResolveDirectoryGrantMigration(ctx, admin, org.ID, client, decision); !errors.Is(err, ErrConflict) {
			t.Fatal("stale re-enrollment review", err)
		}
	}
}
