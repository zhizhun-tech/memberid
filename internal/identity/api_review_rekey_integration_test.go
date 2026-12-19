//go:build integration

package identity

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Exercise the frozen source even after the service schema advances.
func apiReviewSourceStore(t *testing.T) *Store {
	useSourceFormat(t)
	t.Helper()
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, baselineDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	backup, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return applyDatabaseMigrations(ctx, tx, 26, manifestSchema, backup)
	}); err != nil {
		t.Fatal(err)
	}
	return &Store{pool: pool}
}

// Schema 52 predates the directory revisions updated by live enrollment.
func seedSourceEnrollment(t *testing.T, s *Store, org, client string) {
	t.Helper()
	if _, err := s.pool.Exec(t.Context(), "INSERT INTO oidc_application_enablements(organization_id,client_id) VALUES($1,$2)",
		keyOf[Organization](org), keyOf[OIDCApplication](client)); err != nil {
		t.Fatal(err)
	}
}

func TestAPIReviewRekey(t *testing.T) {
	ctx, s := t.Context(), apiReviewSourceStore(t)
	service := NewManagementService(s, nil, nil, 0)
	admins := map[string]Principal{}
	admin := func(n int) string {
		org, _ := organizationAndMember(t, s)
		m, f := administratorMember(t, s, org.ID, n)
		admins[org.ID] = administratorActor(t, s, m, f).Principal()
		return org.ID
	}
	owner, publisher, consumer := admin(71), admin(72), admin(73)
	createAPI := func(uri string) APIResource {
		r, err := service.CreateAPIResource(ctx, admins[owner], owner, apiTestIssuer, apiTestInput(uri))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	source, target := createAPI("https://source.example.test"), createAPI("https://target.example.test")
	app, err := service.CreateOIDCApplication(ctx, admins[publisher], publisher, OIDCApplication{
		DisplayName: "Reader", RedirectURIs: []string{"https://app.example.test/cb"}, Audience: OIDCEnrollable,
	}, strings.Repeat("a", 64), OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	seedSourceEnrollment(t, s, consumer, app.ClientID)
	approve := func(org, authority string, preauthorized bool) {
		view, err := service.APIAccess(ctx, admins[org], org, app.ClientID, source.ID)
		if err != nil {
			t.Fatal(err)
		}
		change := APIAccessChange{view.Review, []APIDecision{{Authority: authority, Scopes: []string{"read"}, Preauthorized: preauthorized}}}
		if err := service.SetAPIAccess(ctx, admins[org], org, app.ClientID, source.ID, change); err != nil {
			t.Fatal(err)
		}
	}
	approve(owner, "resource", false)
	approve(publisher, "client", false)
	approve(consumer, "consumer", true)
	propose := func(parties ...string) APIDelegation {
		d, err := service.ProposeDelegation(ctx, admins[consumer], consumer, DelegationInput{
			ClientID: app.ClientID, SourceID: source.ID, SourceScope: "read", TargetID: target.ID, TargetScopes: []string{"publish"},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, org := range parties {
			d, err = service.DecideDelegation(ctx, admins[org], org, d.ID, DelegationDecision{d.Revision, "approve"}, strings.Repeat("a", 64))
			if err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	active := propose(consumer, owner, publisher)
	p, err := readAPIPolicy(ctx, s.pool, consumer, app.ClientID, source.ID)
	if err != nil || !active.Active {
		t.Fatal("source approvals", err)
	}
	// Mix old and current review inputs in one installation. The publisher
	// is also a second consumer, with a different preauthorization choice.
	view, err := p.review()
	if err != nil {
		t.Fatal(err)
	}
	installOriginalReviews(t, s, view, active)
	approve(publisher, "consumer", false)
	partial := propose(owner)
	withdrawn := propose(owner, consumer, publisher)
	withdrawn, err = service.DecideDelegation(ctx, admins[consumer], consumer, withdrawn.ID, DelegationDecision{withdrawn.Revision, "withdraw"}, "")
	if err != nil {
		t.Fatal(err)
	}
	// The administrator fixture creates synthetic, unregistered grants.
	// Expired handles must stay expired and are outside the ID inventory.
	if _, err := s.pool.Exec(ctx, "UPDATE oidc_grants SET expires_at=now()-interval '1 day'"); err != nil {
		t.Fatal(err)
	}

	input := IDManifestInstallation{Issuer: apiTestIssuer, ProtocolKey: bytes.Repeat([]byte{3}, 32)}
	run := func(t *testing.T, change string, args ...any) (pgx.Tx, map[string]pgtype.UUID, []APIReviewRequired, error) {
		t.Helper()
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		if change != "" {
			if _, err := tx.Exec(ctx, change, args...); err != nil {
				t.Fatal(err)
			}
		}
		plan, _, err := matchIDManifest(ctx, tx, input, "create", nil)
		if err != nil {
			t.Fatal(err)
		}
		data, err := plan.encode(input.ProtocolKey)
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]pgtype.UUID{}
		for _, row := range plan.Mappings {
			ids[row.ID] = ParseRuntimeUUID(row.TargetUUID)
		}
		// Simulate the parent-key swap window on these two tables only.
		// Roll back before the deferred references would be checked.
		_, err = tx.Exec(ctx, `ALTER TABLE oauth_api_decisions
 ALTER CONSTRAINT oauth_api_decisions_resource_id_fkey DEFERRABLE INITIALLY DEFERRED,
 ALTER CONSTRAINT oauth_api_decisions_client_id_fkey DEFERRABLE INITIALLY DEFERRED,
 ALTER CONSTRAINT oauth_api_decisions_organization_id_fkey DEFERRABLE INITIALLY DEFERRED;
 ALTER TABLE oauth_api_delegations DROP CONSTRAINT oauth_api_delegations_id_check,
 ALTER CONSTRAINT oauth_api_delegations_source_id_fkey DEFERRABLE INITIALLY DEFERRED,
 ALTER CONSTRAINT oauth_api_delegations_target_id_fkey DEFERRABLE INITIALLY DEFERRED,
 ALTER CONSTRAINT oauth_api_delegations_client_id_fkey DEFERRABLE INITIALLY DEFERRED,
 ALTER CONSTRAINT oauth_api_delegations_organization_id_fkey DEFERRABLE INITIALLY DEFERRED`)
		if err != nil {
			t.Fatal(err)
		}
		required, err := rekeyAPIReviews(ctx, tx, input, data)
		return tx, ids, required, err
	}

	t.Run("recheck the signed plan before writes", func(t *testing.T) {
		data, _, err := PlanIDReassignment(ctx, s.pool.Config().ConnString(), input, "create", nil)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		tampered := bytes.Clone(data)
		tampered[0] ^= 1
		if _, err := rekeyAPIReviews(ctx, tx, input, tampered); !errors.Is(err, errInvalidManifest) {
			t.Fatal("tampered plan", err)
		}
		if _, err := tx.Exec(ctx, "UPDATE oauth_api_delegations SET revision=revision+1"); err != nil {
			t.Fatal(err)
		}
		if _, err := rekeyAPIReviews(ctx, tx, input, data); !errors.Is(err, errStaleManifest) {
			t.Fatal("stale plan", err)
		}
	})

	t.Run("current chain and partial approvals", func(t *testing.T) {
		tx, ids, required, err := run(t, "")
		if err != nil || len(required) != 0 {
			t.Fatal("rekey", required, err)
		}
		resourceKey := reviewKey("resource", ids[source.ID].String(), p.resourceRevision, p.resourceLifecycle, ids[app.ClientID].String(), p.clientRevision, p.clientLifecycle)
		clientKey := reviewKey("client", resourceKey, p.resource.Revision)
		consumerKey := reviewKey("consumer", clientKey, p.client.Revision, ids[consumer].String(), p.consumerLifecycle, p.activation)
		publisherKey := reviewKey("consumer", clientKey, p.client.Revision, ids[publisher].String(), p.clientLifecycle, "")
		for _, check := range []struct {
			org, authority, key string
			preauthorized       bool
		}{
			{owner, "resource", resourceKey, false}, {publisher, "client", clientKey, false}, {consumer, "consumer", consumerKey, true}, {publisher, "consumer", publisherKey, false},
		} {
			var ok bool
			if err := tx.QueryRow(ctx, `SELECT reviewed=$5 AND preauthorized=$6 AND scopes='{read}' FROM oauth_api_decisions
 WHERE resource_id=$1 AND client_id=$2 AND organization_id=$3 AND authority=$4`, ids[source.ID], ids[app.ClientID], ids[check.org], check.authority, check.key, check.preauthorized).Scan(&ok); err != nil || !ok {
				t.Fatal("decision", check.authority, err)
			}
		}
		expected := reviewKey("delegation", p.consumer.Revision, ids[target.ID].String(), target.Revision, p.resourceLifecycle)
		for _, d := range []APIDelegation{active, partial, withdrawn} {
			var ok bool
			var approved []pgtype.UUID
			if err := tx.QueryRow(ctx, `SELECT reviewed=$6 AND revision=$7 AND withdrawn=$8 AND (secret_sha256 IS NULL)=$8
 AND source_scope='read' AND target_scopes='{publish}',approved_by FROM oauth_api_delegations
 WHERE id=$1 AND organization_id=$2 AND client_id=$3 AND source_id=$4 AND target_id=$5`,
				ids[d.ID], ids[consumer], ids[app.ClientID], ids[source.ID], ids[target.ID], expected, d.Revision, d.Withdrawn).Scan(&ok, &approved); err != nil || !ok || len(approved) != len(d.ApprovedBy) {
				t.Fatal("proposal", err)
			}
			for i, org := range d.ApprovedBy {
				if approved[i] != ids[org] {
					t.Fatal("approver changed")
				}
			}
		}
		var live int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM oidc_grants WHERE expires_at>now()`).Scan(&live); err != nil || live != 0 {
			t.Fatal("expired grants", err)
		}
	})
	for _, tc := range []struct {
		name, sql            string
		args                 []any
		decisions, proposals int
	}{
		{"stale upstream", "UPDATE oauth_api_decisions SET reviewed='' WHERE authority='resource'", nil, 4, 2},
		{"superseded offer", "UPDATE oauth_api_decisions SET revision=gen_random_uuid() WHERE authority='resource'", nil, 3, 2},
		{"disabled resource", "UPDATE oauth_api_resources SET enabled=false WHERE id=$1", []any{p.apiID}, 4, 2},
		{"owner lifecycle", "UPDATE organizations SET lifecycle_revision=lifecycle_revision+1 WHERE id=$1", []any{keyOf[Organization](owner)}, 4, 2},
		{"client revision", "UPDATE oidc_clients SET revision=revision+1 WHERE client_id=$1", []any{p.applicationID}, 4, 2},
		{"target revision", "UPDATE oauth_api_resources SET revision=revision+1 WHERE id=$1", []any{keyOf[APIResource](target.ID)}, 0, 2},
		{"reenrollment", "UPDATE oidc_application_enablements SET activation_id=gen_random_uuid()", nil, 1, 2},
		{"scope outside selection", "UPDATE oauth_api_decisions SET scopes='{publish}' WHERE authority='consumer' AND organization_id=$1", []any{p.consumerID}, 1, 2},
		{"withdrawal", "UPDATE oauth_api_decisions SET scopes='{}',preauthorized=false WHERE authority='consumer' AND organization_id=$1", []any{p.consumerID}, 0, 2},
		{"unapproved source scope", "UPDATE oauth_api_delegations SET source_scope='publish' WHERE id=$1", []any{ParseKey[APIDelegation](active.ID)}, 0, 1},
		{"unknown target scope", "UPDATE oauth_api_delegations SET target_scopes='{other}' WHERE id=$1", []any{ParseKey[APIDelegation](active.ID)}, 0, 1},
		{"stale proposal", "UPDATE oauth_api_delegations SET reviewed='unknown' WHERE id=$1", []any{ParseKey[APIDelegation](active.ID)}, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, ids, required, err := run(t, tc.sql, tc.args...)
			if err != nil || len(required) != tc.decisions+tc.proposals {
				t.Fatal("unexpected reviews", required, err)
			}
			for _, item := range required {
				if item.DelegationID == withdrawn.ID || item.OrganizationID != p.consumerID.canonicalUUID() && tc.decisions <= 1 {
					t.Fatal("unrelated review", item)
				}
			}
			var decisions, proposals int
			if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM oauth_api_decisions WHERE reviewed='' AND cardinality(scopes)>0),
 (SELECT count(*) FROM oauth_api_delegations WHERE reviewed='' AND NOT withdrawn)`).Scan(&decisions, &proposals); err != nil || decisions != tc.decisions || proposals != tc.proposals {
				t.Fatal("wrong invalidation", decisions, proposals, err)
			}
			if tc.decisions <= 1 {
				var kept bool
				if err := tx.QueryRow(ctx, "SELECT reviewed<>'' FROM oauth_api_decisions WHERE authority='consumer' AND organization_id=$1", ids[publisher]).Scan(&kept); err != nil || !kept {
					t.Fatal("unrelated consumer", err)
				}
			}
		})
	}
	t.Run("current UUID chain", func(t *testing.T) {
		_, _, required, err := run(t, `UPDATE oauth_api_decisions SET reviewed=CASE authority WHEN 'resource' THEN $1::text
 WHEN 'client' THEN $2::text ELSE $3::text END WHERE authority<>'consumer' OR organization_id=$4`,
			p.resourceKey(), p.clientKey(), p.consumerKey(), p.consumerID)
		if err != nil || len(required) != 0 {
			t.Fatal("current review was lost", required, err)
		}
	})
	t.Run("unrelated approver", func(t *testing.T) {
		_, _, _, err := run(t, "UPDATE oauth_api_delegations SET approved_by[1]=system_organization_id() WHERE id=$1", ParseKey[APIDelegation](active.ID))
		if err == nil {
			t.Fatal("accepted an unrelated approving organization")
		}
	})
	t.Run("failure after decision updates", func(t *testing.T) {
		tx, _, _, err := run(t, "ALTER TABLE oauth_api_delegations ADD CONSTRAINT fail_swap CHECK(uuid_extract_version(id)=7)")
		if err == nil {
			t.Fatal("accepted a failed delegation update")
		}
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			t.Fatal(err)
		}
		d, err := ActiveDelegation(ctx, s.pool, active.ID)
		if err != nil || !slices.Equal(d.ApprovedBy, active.ApprovedBy) {
			t.Fatal("original approval chain not restored", err)
		}
	})
}
