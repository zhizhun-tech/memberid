//go:build integration

package identity

import (
	"bytes"
	"errors"
	"net/url"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestIDManifest(t *testing.T) {
	ctx := t.Context()
	store := Schema52Fixture(t)
	organizationAndMember(t, store)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := store.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
 VALUES(uuidv7(),'private-fixture',true,true,1,'{}',system_organization_id());
 INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision)
 SELECT uuidv7(),system_organization_id(),client_id,true,1 FROM oidc_clients;
 INSERT INTO application_ids(id) VALUES(uuidv7());
 INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(uuidv7(),system_organization_id(),'https://api.example.test','private-fixture','["read"]',true,1)`)
	seedNativeInventory(t, store)
	address, err := url.Parse(store.pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	q := address.Query()
	q.Set("default_transaction_read_only", "on")
	address.RawQuery = q.Encode()
	installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: bytes.Repeat([]byte{1}, 32)}
	plan := func(action string, previous []byte) ([]byte, *IDManifestChanges, error) {
		return PlanIDReassignment(ctx, address.String(), installation, action, previous)
	}
	data, changes, err := plan("create", nil)
	if err != nil || bytes.Contains(data, []byte("private-fixture")) || bytes.Contains(data, []byte("12345678-0000-4000-8000-000000000001")) {
		t.Fatal("create", err)
	}
	m, err := decodeIDManifest(data, installation.ProtocolKey)
	if err != nil || len(changes.Added) != len(m.Mappings) {
		t.Fatal("manifest", err)
	}
	kinds := map[string]bool{}
	targets := map[ResourceMapping]string{}
	used := map[string]bool{}
	var retained, legacy, roots int
	for _, row := range m.Mappings {
		kinds[row.Kind] = true
		if used[row.TargetUUID] {
			t.Fatal("duplicate destination")
		}
		used[row.TargetUUID] = true
		targets[row.ResourceMapping] = row.TargetUUID
		if row.State == "reservedRoot" && row.ID == store.RootMemberID() {
			roots++
		}
		if row.State == "reserved" || row.Kind == "binding" && row.UUIDVersion != nil && *row.UUIDVersion == 4 {
			if row.TargetUUID != row.UUID {
				t.Fatal("replaced retained ID")
			}
			retained++
			continue
		}
		if row.Kind == "binding" && (row.UUIDVersion == nil || *row.UUIDVersion == 5) {
			legacy++
		}
		id := ParseRuntimeUUID(row.TargetUUID)
		if !id.Valid || id.Bytes[6]>>4 != 4 || id.Bytes[8]>>6 != 2 || row.TargetUUID == row.UUID {
			t.Fatal("invalid destination", row.Kind)
		}
	}
	if len(kinds) != 9 || retained != 2 || legacy != 2 || roots != 1 {
		t.Fatal("coverage", kinds, retained, legacy, roots)
	}
	for _, action := range []string{"verify", "reconcile"} {
		result, delta, err := plan(action, data)
		if err != nil || !bytes.Equal(data, result) || len(delta.Added)+len(delta.Changed)+len(delta.Missing) != 0 {
			t.Fatal(action, err)
		}
	}
	other := Schema52Fixture(t)
	if _, _, err := PlanIDReassignment(ctx, other.pool.Config().ConnString(), installation, "reconcile", data); !errors.Is(err, errInvalidManifest) {
		t.Fatal("cross-database", err)
	}
	for _, otherConfig := range []IDManifestInstallation{
		{Issuer: installation.Issuer, ProtocolKey: bytes.Repeat([]byte{2}, 32)},
		{Issuer: "https://other.example.test", ProtocolKey: installation.ProtocolKey},
	} {
		if _, _, err := PlanIDReassignment(ctx, address.String(), otherConfig, "verify", data); !errors.Is(err, errInvalidManifest) {
			t.Fatal("wrong installation", err)
		}
	}

	exec(`UPDATE oauth_api_resources SET revision=revision+1 WHERE enabled;
 UPDATE members SET manual_block=true;
 INSERT INTO application_ids(id) VALUES(uuidv7());
 UPDATE oauth_api_verifiers SET verifier_id='_verify.'||gen_random_uuid() WHERE verifier_id IS NOT NULL`)
	if result, delta, err := plan("verify", data); !errors.Is(err, errStaleManifest) || result != nil || len(delta.Added) != 1 || len(delta.Changed) != 2 || !delta.VerifiersChanged {
		t.Fatal("missed drift", delta, err)
	}
	reconciled, _, err := plan("reconcile", data)
	if err != nil {
		t.Fatal(err)
	}
	reviewed, err := decodeIDManifest(reconciled, installation.ProtocolKey)
	if err != nil || len(reviewed.Mappings) != len(targets)+1 {
		t.Fatal("incomplete reconciliation", err)
	}
	for _, row := range reviewed.Mappings {
		if target, ok := targets[row.ResourceMapping]; ok && target != row.TargetUUID {
			t.Fatal("reviewed ID changed")
		}
	}
	if _, _, err := plan("verify", reconciled); err != nil {
		t.Fatal(err)
	}
	// A verifier issued since planning can occupy a reviewed destination.
	exec("UPDATE oauth_api_verifiers SET verifier_id=$1 WHERE verifier_id IS NOT NULL", VerifierPrefix+m.Mappings[0].TargetUUID)
	if _, _, err := plan("reconcile", reconciled); !errors.Is(err, errInvalidManifest) {
		t.Fatal("reused verifier ID", err)
	}
}

func TestIDManifestTransactionVerification(t *testing.T) {
	store := Schema52Fixture(t)
	ctx := t.Context()
	input := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: bytes.Repeat([]byte{3}, 32)}
	data, _, err := PlanIDReassignment(ctx, store.pool.Config().ConnString(), input, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO application_ids(id) VALUES(uuidv7())"); err != nil {
			return err
		}
		_, _, err := matchIDManifest(ctx, tx, input, "verify", data)
		return err
	})
	if !errors.Is(err, errStaleManifest) {
		t.Fatal("accepted stale plan in caller transaction", err)
	}
	if _, _, err := PlanIDReassignment(ctx, store.pool.Config().ConnString(), input, "verify", data); err != nil {
		t.Fatal("rollback", err)
	}
}
