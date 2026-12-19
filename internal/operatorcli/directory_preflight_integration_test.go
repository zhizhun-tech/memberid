//go:build integration

package operatorcli

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func directoryReport(t *testing.T, dir string, collision bool) (identity.DirectoryPreflight, string) {
	t.Helper()
	var out, diag bytes.Buffer
	err := run(t.Context(), []string{"database", "directory-preflight", "--directory", dir}, &out, &diag)
	if (err != nil) != collision || err != nil && !strings.Contains(err.Error(), "SCIM audience already reserved") || diag.Len() != 0 {
		t.Fatal("unexpected preflight result", err, diag.String())
	}
	var report identity.DirectoryPreflight
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	return report, out.String()
}

func TestDirectoryPreflight(t *testing.T) {
	store, dir := registrationFixture(t)
	ctx, db, principal := t.Context(), store.Database(), identity.OperatorPrincipal()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	org := func(name string) string {
		t.Helper()
		o, err := store.CreateOrganization(ctx, principal, name)
		if err != nil {
			t.Fatal(err)
		}
		return o.ID
	}
	owner, consumer, withdrawn := org("Publisher"), org("Consumer"), org("Withdrawn")
	unjoined, disabled := org("Not enrolled"), org("Disabled")
	member, err := store.CreateMember(ctx, principal, unjoined, "Private Member")
	if err != nil {
		t.Fatal(err)
	}
	verifier := config.SecretHash(config.RandomSecret())
	app := func(published bool) string {
		t.Helper()
		client, err := store.CreateOIDCClient(ctx, principal, identity.OIDCClientRegistration{
			DisplayName: "Reader", OwnerOrganizationID: owner, Published: published,
			Client: identity.OIDCClient{SubjectKind: "member", ClientCredentials: true, SecretSHA256: verifier},
		}, identity.OIDCURLPolicy{})
		if err != nil {
			t.Fatal(err)
		}
		return client.ClientID
	}
	client, private, off := app(true), app(false), app(true)
	exec("UPDATE organizations SET status='disabled' WHERE id=$1", disabled)
	exec("UPDATE oidc_clients SET enabled=false WHERE client_id=$1", off)
	exec(`INSERT INTO oidc_application_enablements(organization_id,client_id,allow_sign_in)
		VALUES ($1,$3,false),($2,$3,NULL)`, consumer, disabled, client)
	exec(`INSERT INTO application_withdrawals(organization_id,application_id,resource_kind)
		VALUES($1,$2,'oidcApplication'),($3,$4,'oidcApplication')`, withdrawn, client, consumer, off)
	exec(`WITH g AS (
		INSERT INTO member_groups (id,organization_id,display_name) VALUES(gen_random_uuid(),$1,'Selected') RETURNING id
	), v AS (
		INSERT INTO oidc_group_visibility VALUES($1,$2,3) RETURNING organization_id,client_id
	) INSERT INTO oidc_visible_groups SELECT organization_id,client_id,g.id FROM v,g`, consumer, client)
	exec(`INSERT INTO management_application_identities
		(id,organization_id,client_id,assigned,directory_provisioning,revision,member_directory_read,group_directory_read_grant,enrollment_read_grant)
		VALUES (gen_random_uuid(),$1,$6,false,false,2,true,gen_random_uuid(),gen_random_uuid()),
			(gen_random_uuid(),$2,$6,false,false,2,true,gen_random_uuid(),gen_random_uuid()),
			(gen_random_uuid(),$3,$6,false,false,3,true,NULL,NULL),
			(gen_random_uuid(),$4,$6,true,true,4,true,NULL,NULL),
			(gen_random_uuid(),$5,$6,false,false,1,true,NULL,NULL),
			(gen_random_uuid(),$4,$7,false,false,1,true,NULL,NULL),
			(gen_random_uuid(),$1,$8,false,false,1,true,NULL,NULL),
			(gen_random_uuid(),$3,$8,false,false,1,true,NULL,NULL),
			(gen_random_uuid(),$1,$7,false,false,2,false,NULL,NULL)`,
		owner, consumer, withdrawn, unjoined, disabled, client, private, off)

	// A live legacy token keeps its unrelated role and provisioning access,
	// even though this pair would require a decision under the new model.
	before, err := store.AssignedApplicationIdentity(ctx, client, unjoined)
	if err != nil || !before.MemberDirectoryRead || !before.Assigned || !before.DirectoryProvisioning {
		t.Fatal("expected legacy authority", err)
	}
	var token string
	if err := db.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&token); err != nil {
		t.Fatal(err)
	}
	if err := store.IssueApplicationToken(ctx, before.ID, client, verifier, token, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var result string
		if err := db.QueryRow(ctx, `SELECT jsonb_build_array(
			(SELECT jsonb_agg(i ORDER BY id) FROM management_application_identities i),
			(SELECT jsonb_agg(t ORDER BY id) FROM management_application_tokens t),
			(SELECT jsonb_agg(e ORDER BY organization_id,client_id) FROM oidc_application_enablements e),
			(SELECT jsonb_agg(w ORDER BY organization_id,application_id) FROM application_withdrawals w),
			(SELECT jsonb_agg(p ORDER BY organization_id,client_id) FROM oidc_organization_application_policies p),
			(SELECT jsonb_agg(v ORDER BY organization_id,client_id,group_id) FROM oidc_visible_groups v),
			(SELECT count(*) FROM management_events))::text`).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	dsn, err := url.Parse(os.Getenv("MEMBERID_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	query := dsn.Query()
	query.Set("default_transaction_read_only", "on")
	dsn.RawQuery = query.Encode()
	t.Setenv("MEMBERID_DATABASE_URL", dsn.String())
	original := snapshot()
	report, first := directoryReport(t, dir, false)
	_, second := directoryReport(t, dir, false)
	if first != second || original != snapshot() {
		t.Fatal("preflight changed data or produced different reports")
	}
	for _, privateValue := range []string{member.ID, "Private Member", verifier, token} {
		if strings.Contains(first, privateValue) {
			t.Fatal("unexpected Member or credential material in preflight")
		}
	}
	if _, got, err := store.VerifyApplicationToken(ctx, before.ID, token, client); err != nil || got != unjoined {
		t.Fatal("existing token stopped working", err)
	}
	if after, err := store.AssignedApplicationIdentity(ctx, client, unjoined); err != nil || after != before {
		t.Fatal("legacy authority changed", err)
	}
	if report.PairCount != 10 || len(report.Pairs) != 10 || report.SchemaVersion != identity.SchemaVersion || report.SCIMResource != operatorIssuer+"/scim/v2" {
		t.Fatal("incomplete directory inventory")
	}
	pairs := map[[2]string]identity.DirectoryPreflightPair{}
	for _, p := range report.Pairs {
		pairs[[2]string{p.OrganizationID, p.ClientID}] = p
	}
	own := pairs[[2]string{owner, client}]
	enrolled := pairs[[2]string{consumer, client}]
	if own.MemberRead.Status != "retained" || own.EnrollmentRead.Status != "retained" || own.GroupDirectoryRead.Status != "retained" || own.SelectedGroupCount != 0 ||
		!enrolled.ExplicitEnrollment || !enrolled.ExternalSignInDefault || enrolled.SignInPolicy != "block" || enrolled.PolicyAllowsSignIn ||
		enrolled.SelectedGroupCount != 1 || enrolled.GroupSelectionRevision != 3 || enrolled.GroupDirectoryRead.Status != "retained" ||
		enrolled.EnrollmentRead.Status != "invalid" || enrolled.EnrollmentRead.Reason != "ownerRequired" {
		t.Fatal("incorrect owner or consumer rights", own, enrolled)
	}
	if revoked := pairs[[2]string{consumer, off}]; !revoked.Withdrawn || revoked.MemberRead.Reason != "notGranted" {
		t.Fatal("withdrawal without residual grants", revoked)
	}
	for key, reason := range map[[2]string]string{
		{withdrawn, client}: "withdrawn", {unjoined, client}: "notEnrolled", {unjoined, private}: "unpublished",
		{disabled, client}: "organizationDisabled", {owner, off}: "clientDisabled", {withdrawn, off}: "notEnrolled", {owner, private}: "notGranted",
	} {
		if got := pairs[key].MemberRead.Reason; got != reason {
			t.Errorf("want %s, got %s", reason, got)
		}
	}
	if counts := report.Counts["memberRead"]; counts["retained"] != 2 || counts["inactive"] != 4 || counts["pendingReview"] != 4 || counts["invalid"] != 0 {
		t.Fatal("incorrect Member totals", counts)
	}
}

func TestDirectoryPreflightReservations(t *testing.T) {
	for _, kind := range []string{"disabled API", "historical evidence", "current evidence"} {
		t.Run(kind, func(t *testing.T) {
			store, dir := registrationFixture(t)
			ctx, db := t.Context(), store.Database()
			const uri = operatorIssuer + "/scim/v2"
			if _, err := db.Exec(ctx, "INSERT INTO oauth_evidence_audiences(uri) VALUES($1),($2)", uri+"/", operatorIssuer+"/SCIM/v2"); err != nil {
				t.Fatal(err)
			}
			if report, _ := directoryReport(t, dir, false); report.APIReserved || report.EvidenceReserved || report.PairCount != 0 {
				t.Fatal("expected exact matching and an empty inventory")
			}
			var err error
			switch kind {
			case "disabled API":
				_, err = db.Exec(ctx, `INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
					VALUES(gen_random_uuid(),system_organization_id(),$1,'Disabled','[{"name":"read","description":"Read"}]',false,2)`, uri)
			case "historical evidence":
				_, err = db.Exec(ctx, "INSERT INTO oauth_evidence_audiences(uri) VALUES($1)", uri)
			case "current evidence":
				_, err = store.CreateOIDCClient(ctx, identity.OperatorPrincipal(), identity.OIDCClientRegistration{
					DisplayName: "Evidence", OwnerOrganizationID: store.SystemOrganizationID(), Client: identity.OIDCClient{
						SubjectKind: "factor", SecretSHA256: config.SecretHash(config.RandomSecret()), RedirectURIs: []string{"https://app.example.test/callback"},
						EvidenceScope: "example.read", EvidenceAudience: uri,
					},
				}, identity.OIDCURLPolicy{})
			}
			if err != nil {
				t.Fatal(err)
			}
			report, _ := directoryReport(t, dir, true)
			if report.APIReserved != (kind == "disabled API") || report.EvidenceReserved != (kind != "disabled API") {
				t.Fatal("missing reservation", report)
			}
		})
	}
}
