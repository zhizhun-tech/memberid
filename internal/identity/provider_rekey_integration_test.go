//go:build integration

package identity

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestProviderCredentialReassignment(t *testing.T) {
	useSourceFormat(t)
	ctx := t.Context()
	// Keep the source at the released version, even after the service moves on.
	dsn := baselineDatabase(t)
	db := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		return applyDatabaseMigrations(ctx, tx, 26, 52, prepared)
	}); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{4}, 32)
	cipher, err := providerCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	apps := seedRekeySources(t, db, cipher)
	ding := apps[0]
	if _, err := db.Exec(ctx, `INSERT INTO authentication_providers(id,organization_id,type,deleted_at)
 VALUES(uuidv7(),$1,'feishu',now())`, ding.org); err != nil {
		t.Fatal(err)
	}
	var check provisioningCheck
	check.User, check.SearchRevision = "example-employee", 15
	if err := db.QueryRow(ctx, `INSERT INTO dingtalk_provisioning_guards(provider_id,external_member_id,departure_revision,expires_at)
 VALUES($1,$2,12,now()+interval '6 minutes') RETURNING verification_id::text,expires_at`, ding.provider, check.User).Scan(&check.verificationID, &check.Expires); err != nil {
		t.Fatal(err)
	}
	installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: bytes.Repeat([]byte{3}, 32)}
	reviewed, _, err := PlanIDReassignment(ctx, dsn, installation, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := decodeIDManifest(reviewed, installation.ProtocolKey)
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string]pgtype.UUID{}
	for _, row := range plan.Mappings {
		targets[row.UUID] = ParseRuntimeUUID(row.TargetUUID)
	}
	originalSelection, err := directorySelectionAAD(ding.org, ding.provider, 7, 0, 9)
	if err != nil {
		t.Fatal(err)
	}
	pick := cipher.Seal(nil, nil, []byte("synthetic selection"), originalSelection)

	// Snapshot every column except the fields that are supposed to change.
	const state = `SELECT (to_jsonb(d)-'secret_ciphertext')::text,(to_jsonb(f)-'secret_ciphertext')::text,
 (to_jsonb(g)-'verification_id')::text FROM dingtalk_applications d,feishu_applications f,dingtalk_provisioning_guards g`
	var original [3]string
	if err := db.QueryRow(ctx, state).Scan(&original[0], &original[1], &original[2]); err != nil {
		t.Fatal(err)
	}
	expectRollback := errors.New("stop before the coordinated resource rewrite")
	tampered := bytes.Clone(reviewed)
	tampered[0] ^= 1
	for _, tc := range []struct {
		name string
		want error
	}{
		{"tampered manifest", errInvalidManifest},
		{"stale inventory", errStaleManifest},
		{"wrong provider key", ErrProviderConfiguration},
		{"swapped organization", ErrProviderConfiguration},
		{"corrupt second ciphertext", ErrProviderConfiguration},
		{"rollback", expectRollback},
		{"retry", expectRollback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1,$2)", databaseMaintenanceNamespace, databaseMaintenanceLock); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "LOCK TABLE dingtalk_applications,feishu_applications,dingtalk_provisioning_guards IN SHARE MODE"); err != nil {
					return err
				}
				data, k := reviewed, key
				var err error
				switch tc.name {
				case "tampered manifest":
					data = tampered
				case "stale inventory":
					_, err = tx.Exec(ctx, "UPDATE authentication_providers SET deleted_at=now() WHERE type='dingtalk'")
				case "wrong provider key":
					k = bytes.Repeat([]byte{2}, 32)
				case "swapped organization":
					aad, e := credentialAAD(ding.kind, apps[1].org, ding.provider, ding.tenant, ding.client, 7)
					if e != nil {
						return e
					}
					_, err = tx.Exec(ctx, "UPDATE dingtalk_applications SET secret_ciphertext=$1", cipher.Seal(nil, nil, ding.secret, aad))
				case "corrupt second ciphertext":
					_, err = tx.Exec(ctx, "UPDATE feishu_applications SET secret_ciphertext=substring(secret_ciphertext from 2)")
				}
				if err != nil {
					return err
				}
				if err := check.validate(ctx, tx, ding.provider.canonicalUUID()); err != nil {
					t.Fatal("original verification unavailable", err)
				}
				if err := rebindProviderCredentials(ctx, tx, installation, data, k); err != nil {
					return err
				}
				var after [3]string
				if err := tx.QueryRow(ctx, state).Scan(&after[0], &after[1], &after[2]); err != nil {
					return err
				}
				if after != original {
					t.Fatal("provider metadata or departure barrier changed")
				}
				for _, a := range apps {
					a.verify(t, tx, cipher, targets, pick)
				}
				if err := check.validate(ctx, tx, ding.provider.canonicalUUID()); !errors.Is(err, errEmployeeChanged) {
					t.Fatal("old verification generation survived", err)
				}
				return expectRollback
			})
			if err != tc.want {
				t.Fatal("unexpected result", err)
			}
			var intact bool
			if err := db.QueryRow(ctx, `SELECT d.secret_ciphertext=$1 AND f.secret_ciphertext=$2 AND g.verification_id=$3
 FROM dingtalk_applications d,feishu_applications f,dingtalk_provisioning_guards g`, ding.ciphertext, apps[1].ciphertext, check.verificationID).Scan(&intact); err != nil || !intact {
				t.Fatal("incomplete rollback", err)
			}
		})
	}
}

type rekeySource struct {
	kind, tenant, client    string
	org                     OrganizationID
	provider                ProviderID
	secret, aad, ciphertext []byte
}

func seedRekeySources(t *testing.T, db *pgx.Conn, cipher cipher.AEAD) []rekeySource {
	t.Helper()
	ctx := t.Context()
	apps := []rekeySource{
		{kind: "dingtalk", tenant: "example-corp", client: "example-client"},
		{kind: "feishu", tenant: "example-tenant", client: "cli_example"},
	}
	for i := range apps {
		a := &apps[i]
		if err := db.QueryRow(ctx, `INSERT INTO organizations(id,name) VALUES(uuidv7(),'Example') RETURNING id,uuidv7()`).Scan(&a.org.value, &a.provider.value); err != nil {
			t.Fatal(err)
		}
		a.secret = []byte(rand.Text())
		var err error
		a.aad, err = credentialAAD(a.kind, a.org, a.provider, a.tenant, a.client, 7)
		if err != nil {
			t.Fatal(err)
		}
		a.ciphertext = cipher.Seal(nil, nil, a.secret, a.aad)
		sql := `INSERT INTO dingtalk_applications(organization_id,provider_id,corp_id,client_id,revision,secret_ciphertext,
 authorization_status,authorization_revision,last_revocation_revision,directory_revision)
 VALUES($1,$2,$3,$4,7,$5,'active',11,9,15)`
		if a.kind == "feishu" {
			sql = `INSERT INTO feishu_applications(organization_id,provider_id,tenant_key,client_id,revision,secret_ciphertext,
 display_name,enabled,authorization_status,authorization_revision)
 VALUES($1,$2,$3,$4,7,$5,'Example',false,'revoked',11)`
		}
		if _, err := db.Exec(ctx, sql, a.org, a.provider, a.tenant, a.client, a.ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	return apps
}

func (a rekeySource) verify(t *testing.T, tx pgx.Tx, cipher cipher.AEAD, targets map[string]pgtype.UUID, pick []byte) {
	t.Helper()
	ctx := t.Context()

	var sealed []byte
	if err := tx.QueryRow(ctx, "SELECT secret_ciphertext FROM "+a.kind+"_applications").Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	org := OrganizationID{value: targets[a.org.canonicalUUID()]}
	provider := ProviderID{value: targets[a.provider.canonicalUUID()]}
	aad, err := credentialAAD(a.kind, org, provider, a.tenant, a.client, 7)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := cipher.Open(nil, nil, sealed, aad)
	if err != nil || !bytes.Equal(plain, a.secret) || bytes.Contains(sealed, a.secret) {
		t.Fatal("destination credential failed", a.kind)
	}
	if _, err := cipher.Open(nil, nil, sealed, a.aad); err == nil {
		t.Fatal("original context accepted", a.kind)
	}
	if a.kind == "dingtalk" {
		next, err := directorySelectionAAD(org, provider, 7, 0, 9)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cipher.Open(nil, nil, pick, next); err == nil {
			t.Fatal("old directory selection accepted")
		}
	}
}
