//go:build integration

package identity

import "testing"

func TestDirectoryPreflightFrozenSources(t *testing.T) {
	ctx := t.Context()
	const issuer = "https://id.example.test"
	t.Run("checkpoint", func(t *testing.T) {
		db := Schema52Fixture(t).Database()
		if _, err := db.Exec(ctx, "INSERT INTO oauth_evidence_audiences(uri) VALUES($1)", issuer+"/scim/v2"); err != nil {
			t.Fatal(err)
		}
		report, err := InspectDirectory(ctx, db.Config().ConnString(), issuer)
		if err != nil || report.SchemaVersion != 52 || !report.EvidenceReserved || report.PairCount != 0 {
			t.Fatal(report, err)
		}
	})
	dsn := schema53Database(t)
	db := recoveryConnection(t, dsn)
	// Exercise the real historical columns before and after each grant type
	// appeared. No origin, policy or credential comes from a running service.
	for i, change := range []string{"", upgrade54, upgrade55, upgrade56, upgrade57, upgrade58} {
		version := 53 + i
		if change != "" {
			if _, err := db.Exec(ctx, change); err != nil {
				t.Fatal(err)
			}
		}
		if version == 54 {
			if _, err := db.Exec(ctx, `WITH tenant AS (
				INSERT INTO organizations(id,display_name) VALUES(gen_random_uuid(),'Owner') RETURNING id
			), app AS (
				INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
				SELECT gen_random_uuid(),'Reader',true,false,1,jsonb_build_object('subjectKind','member',
					'clientCredentials',true,'secret_sha256',repeat('a',64)),id,id FROM tenant
				RETURNING client_id,owner_organization_id
			) INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision,member_directory_read)
				SELECT gen_random_uuid(),owner_organization_id,client_id,false,1,true FROM app`); err != nil {
				t.Fatal(err)
			}
		}
		if version == 58 {
			if _, err := db.Exec(ctx, "UPDATE management_application_identities SET group_directory_read_grant=gen_random_uuid(),enrollment_read_grant=gen_random_uuid()"); err != nil {
				t.Fatal(err)
			}
		}
		report, err := InspectDirectory(ctx, dsn, issuer)
		if err != nil || report.SchemaVersion != version {
			t.Fatalf("schema %d: %+v %v", version, report, err)
		}
		if version == 53 {
			if report.PairCount != 0 {
				t.Fatal("unexpected grants before schema 54")
			}
			continue
		}
		want := "inactive"
		if version == 58 {
			want = "retained"
		}
		if len(report.Pairs) != 1 || report.Pairs[0].MemberRead.Status != "retained" ||
			report.Pairs[0].GroupDirectoryRead.Status != want || report.Pairs[0].EnrollmentRead.Status != want {
			t.Fatal(version, report)
		}
	}
	// A stored choice alone cannot prove eligibility for the target profile.
	if _, err := db.Exec(ctx, "UPDATE oidc_clients SET registration=registration-'clientCredentials'"); err != nil {
		t.Fatal(err)
	}
	report, err := InspectDirectory(ctx, dsn, issuer)
	if err != nil || len(report.Pairs) != 1 || report.Pairs[0].MemberRead.Reason != "ineligibleProfile" ||
		report.Counts["enrollmentRead"]["invalid"] != 1 || report.Counts["groupDirectoryRead"]["invalid"] != 1 {
		t.Fatal(report, err)
	}
}
