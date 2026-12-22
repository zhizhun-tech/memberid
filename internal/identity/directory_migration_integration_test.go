//go:build integration

package identity

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestDirectoryUpgradeFrom58(t *testing.T) {
	ctx := t.Context()
	legacy := Schema58Fixture(t)
	dsn := legacy.pool.Config().ConnString()
	owner, _ := organizationAndMember(t, legacy)
	consumer, person := organizationAndMember(t, legacy)
	pending, hidden := organizationAndMember(t, legacy)
	disabled, _ := organizationAndMember(t, legacy)
	revoked, _ := organizationAndMember(t, legacy)
	client, _ := directoryRegistration(t, legacy, owner.ID)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := legacy.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE organizations SET status='disabled' WHERE id=$1", disabled.ID)
	exec("UPDATE oidc_clients SET owner_blocked=true,owner_activation_id=gen_random_uuid() WHERE client_id=$1", client)
	var activation string
	if err := legacy.pool.QueryRow(ctx, "SELECT owner_activation_id FROM oidc_clients WHERE client_id=$1", client).Scan(&activation); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO oidc_application_enablements(organization_id,client_id,allow_sign_in)
  VALUES($1,$4,false),($2,$4,NULL),($3,$4,true)`, consumer.ID, disabled.ID, revoked.ID, client)
	exec(`INSERT INTO application_withdrawals(organization_id,application_id,resource_kind)
 VALUES($1,$2,'oidcApplication')`, pending.ID, client)
	for _, org := range []string{consumer.ID, pending.ID} {
		exec(`WITH g AS (
  INSERT INTO member_groups (id,organization_id,display_name) VALUES(gen_random_uuid(),$1,'Selected') RETURNING id
 ), v AS (INSERT INTO oidc_group_visibility VALUES($1,$2,3) RETURNING organization_id,client_id)
 INSERT INTO oidc_visible_groups SELECT organization_id,client_id,g.id FROM v,g`, org, client)
	}
	exec(`INSERT INTO management_application_identities
 (id,organization_id,client_id,assigned,directory_provisioning,revision,member_directory_read,group_directory_read_grant,enrollment_read_grant)
 VALUES (gen_random_uuid(),$1,$6,false,false,2,true,gen_random_uuid(),gen_random_uuid()),
 (gen_random_uuid(),$2,$6,false,false,7,true,gen_random_uuid(),NULL),
 (gen_random_uuid(),$3,$6,false,true,4,true,gen_random_uuid(),NULL),
 (gen_random_uuid(),$4,$6,false,false,5,true,NULL,NULL),
 (gen_random_uuid(),$5,$6,false,false,6,false,NULL,NULL)`, owner.ID, consumer.ID, pending.ID, disabled.ID, revoked.ID, client)
	type proof struct{ id, token string }
	issue := func(org string, revision int, minutes int) proof {
		t.Helper()
		var p proof
		if err := legacy.pool.QueryRow(ctx, `INSERT INTO management_application_tokens
  (id,identity_id,identity_revision,expires_at,group_directory_read_grant,enrollment_read_grant)
  SELECT gen_random_uuid(),id,$2,now()+make_interval(mins=>$3),group_directory_read_grant,enrollment_read_grant
  FROM management_application_identities WHERE organization_id=$1
  RETURNING identity_id::text,id::text`, org, revision, minutes).Scan(&p.id, &p.token); err != nil {
			t.Fatal(err)
		}
		return p
	}
	own, valid, remaining := issue(owner.ID, 2, 10), issue(consumer.ID, 7, 10), issue(pending.ID, 4, 10)
	rejected := []proof{issue(consumer.ID, 6, 10), issue(consumer.ID, 7, -1), issue(disabled.ID, 5, 10), issue(revoked.ID, 6, 10)}
	const issuer = "https://id.example.test"
	review, err := InspectDirectory(ctx, dsn, issuer)
	if err != nil || review.PairCount != 5 || review.Counts["memberRead"]["pendingReview"] != 1 {
		t.Fatal(review, err)
	}
	name := legacy.pool.Config().ConnConfig.Database
	legacy.Close()
	waitForFixtureDisconnect(t, name, nil)
	var backup []byte
	result, err := UpgradeDatabase(ctx, dsn, func(ctx context.Context, snapshot string, version int) (UpgradePreparation, error) {
		c := recoveryConnection(t, dsn)
		backup = recoveryTool(t, c, nil, "pg_dump", "--snapshot="+snapshot, "--format=custom", "--no-owner", "--no-acl")
		closeUpgradeFixture(t, c)
		waitForFixtureClients(t, name, nil, 1)
		prep, err := syntheticBackup(ctx, snapshot, version)
		prep.ReviewDirectory = func(locked DirectoryPreflight) error {
			if !reflect.DeepEqual(locked, review) {
				return errors.New("preflight changed")
			}
			return nil
		}
		return prep, err
	})
	if err != nil || !result.Upgraded || result.Directory == nil || result.Directory.PairCount != 5 || result.Directory.PendingPairs != 1 ||
		result.Directory.SourceVersion != 58 || !reflect.DeepEqual(review.Counts, result.Directory.Counts) {
		t.Fatal(result, err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	assertFreshSchema(t, store)
	var preserved bool
	if err := store.pool.QueryRow(ctx, `SELECT e.owner_identity_id=$3 AND NOT p.allowed AND p.policy='block'
 AND p.activation_id=$4 AND NOT EXISTS (SELECT FROM oidc_organization_application_policies WHERE organization_id=$5 AND client_id=$1)
 FROM oidc_application_enablements e JOIN oidc_organization_application_policies p USING (client_id,organization_id)
 WHERE e.client_id=$1 AND e.organization_id=$2`, client, owner.ID, own.id, activation, pending.ID).Scan(&preserved); err != nil || !preserved {
		t.Fatal("owner identity, login block, activation or external withdrawal changed", err)
	}
	if _, err := SCIMTokenAccess(ctx, store.pool, valid.id, valid.token, client); !errors.Is(err, ErrInvalidSCIMToken) {
		t.Fatal("management token gained SCIM access during upgrade", err)
	}
	service := NewManagementService(store, nil, nil, 0)
	verify := func(token proof) Principal {
		t.Helper()
		p, _, err := store.VerifyApplicationToken(ctx, token.id, token.token, client)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := verify(valid); p.kind != directoryApplicationPrincipal {
		t.Fatal("role changed")
	} else {
		if entry, err := service.DirectoryMember(ctx, p, consumer.ID, person.ID); err != nil || entry.MemberID != person.ID {
			t.Fatal(entry, err)
		}
		if page, err := service.SearchDirectoryGroups(ctx, p, consumer.ID, "", "", 10); err != nil || len(page.Items) != 1 || page.Items[0].DisplayName != "Selected" {
			t.Fatal(page, err)
		}
	}
	if page, err := service.SearchDirectoryGroups(ctx, verify(own), owner.ID, "", "", 10); err != nil || len(page.Items) != 0 {
		t.Fatal(page, err)
	}
	if _, err := service.EnrolledOrganization(ctx, verify(own), pending.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("unexpected customer disclosure", err)
	}
	p := verify(remaining)
	if _, err := service.DirectoryMember(ctx, p, pending.ID, hidden.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	if _, err := service.DirectorySources(ctx, p, pending.ID, ""); err != nil {
		t.Fatal("lost unrelated provisioning", err)
	}
	for _, token := range rejected {
		if _, _, err := store.VerifyApplicationToken(ctx, token.id, token.token, client); !errors.Is(err, ErrManagementSession) {
			t.Fatal("lost or expired access revived", err)
		}
	}
	var intact bool
	if err := store.pool.QueryRow(ctx, `SELECT
  EXISTS(SELECT FROM directory_grant_migrations WHERE organization_id=$1 AND pending_review AND snapshot->'memberRead'->>'reason'='withdrawn') AND
  EXISTS(SELECT FROM application_withdrawals WHERE organization_id=$1) AND
  NOT EXISTS(SELECT FROM oidc_application_enablements WHERE organization_id=$1) AND
  NOT EXISTS(SELECT FROM oidc_group_visibility WHERE organization_id=$1) AND
  NOT EXISTS(SELECT FROM management_application_identities WHERE organization_id=$1 AND group_directory_read_grant IS NOT NULL) AND
  EXISTS(SELECT FROM oidc_application_enablements WHERE organization_id=$2 AND allow_sign_in=false) AND
  EXISTS(SELECT FROM management_application_identities WHERE organization_id=$3 AND member_enumeration_grant IS NOT NULL) AND
  EXISTS(SELECT FROM management_application_identities WHERE organization_id=$4 AND member_lookup_grant IS NULL)`,
		pending.ID, consumer.ID, disabled.ID, revoked.ID).Scan(&intact); err != nil || !intact {
		t.Fatal("migration changed enrollment or disabled grants", err)
	}
	member, factor := administratorMember(t, store, pending.ID, 2)
	admin := administratorActor(t, store, member, factor).Principal()
	preview, err := service.DirectoryGrant(ctx, admin, pending.ID, client)
	if err != nil || preview.Pending == nil || preview.Pending.MemberRead.Reason != "withdrawn" || preview.SelectedGroupCount != 0 {
		t.Fatal("missing review after upgrade", err)
	}
	if err := service.SetOIDCEnablement(ctx, admin, pending.ID, client, true); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetMemberDirectoryRead(ctx, admin, pending.ID, client, true); !errors.Is(err, ErrIneligible) {
		t.Fatal("unreviewed grant activated", err)
	}
	if _, err := service.DirectoryMember(ctx, verify(remaining), pending.ID, hidden.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("enrollment restored access", err)
	}
	read := MemberAccessRead
	decision := DirectoryMigrationDecision{ExpectedRevision: &preview.Revision, Decision: "grant", MemberAccess: &read}
	if _, err := service.ResolveDirectoryGrantMigration(ctx, admin, pending.ID, client, decision); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted review from before enrollment", err)
	}
	current, err := service.DirectoryGrant(ctx, admin, pending.ID, client)
	if err != nil {
		t.Fatal(err)
	}
	decision.ExpectedRevision = &current.Revision
	resolved, err := service.ResolveDirectoryGrantMigration(ctx, admin, pending.ID, client, decision)
	if err != nil || resolved.Pending != nil || resolved.SignInPolicy != current.SignInPolicy ||
		resolved.Effective.MemberAccess != read || resolved.Effective.GroupDirectoryRead || resolved.SelectedGroupCount != 0 {
		t.Fatal("incorrect reviewed grant after upgrade", resolved, err)
	}
	if _, err := service.DirectoryMember(ctx, verify(remaining), pending.ID, hidden.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("new approval upgraded a pre-migration token", err)
	}
	restored := recoveryConnection(t, testdb.Create(t))
	recoveryTool(t, restored, backup, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	if err := restored.QueryRow(ctx, `SELECT (SELECT version FROM memberid_schema)=58 AND EXISTS(
 SELECT FROM management_application_identities i JOIN management_application_tokens t ON t.identity_id=i.id
 WHERE i.id=$1 AND t.id=$2 AND i.member_directory_read AND i.directory_provisioning AND i.revision=t.identity_revision)`,
		remaining.id, remaining.token).Scan(&intact); err != nil || !intact {
		t.Fatal("restored source mismatch", err)
	}
}

func TestDirectoryUpgradeRechecksReservations(t *testing.T) {
	ctx := t.Context()
	legacy := Schema58Fixture(t)
	dsn := legacy.pool.Config().ConnString()
	const issuer = "https://id.example.test"
	report, err := InspectDirectory(ctx, dsn, issuer)
	if err != nil || report.EvidenceReserved {
		t.Fatal(report, err)
	}
	if _, err := legacy.pool.Exec(ctx, "INSERT INTO oauth_evidence_audiences(uri) VALUES($1)", issuer+SCIMResourcePath); err != nil {
		t.Fatal(err)
	}
	name := legacy.pool.Config().ConnConfig.Database
	legacy.Close()
	waitForFixtureDisconnect(t, name, nil)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err == nil || !strings.Contains(err.Error(), "SCIM audience already reserved") {
		t.Fatal("missed conflict", err)
	}
	c := recoveryConnection(t, dsn)
	var version int
	if err := c.QueryRow(ctx, "SELECT version FROM memberid_schema").Scan(&version); err != nil || version != 58 {
		t.Fatal(version, err)
	}
}
