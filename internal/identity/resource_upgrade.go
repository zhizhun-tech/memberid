package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Report incompatible current keys without including the IDs in operator logs.
func checkResourceIDs(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, version int) error {
	if version < 26 || version >= 52 {
		return nil
	}
	if version >= 30 {
		var conflicts int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM organization_login_slugs WHERE slug ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'").Scan(&conflicts); err != nil {
			return err
		}
		if conflicts != 0 {
			return fmt.Errorf("organization_login_slugs.slug: %d UUID-shaped login names conflict with organization IDs; rename them on the source installation before upgrading", conflicts)
		}
	}
	for _, field := range []struct {
		table, column string
		kind          Kind
		since         int
	}{
		{"organizations", "id", OrganizationKind, 26},
		{"members", "id", MemberKind, 26},
		{"authentication_factors", "id", FactorKind, 26},
		{"saml_service_providers", "id", ApplicationKind, 26},
		{"oidc_clients", "client_id", ApplicationKind, 29},
		{"application_ids", "id", ApplicationKind, 32},
		{"authentication_requests", "client_id", ApplicationKind, 26},
		{"oidc_grants", "client_id", ApplicationKind, 26},
		{"console_logins", "switch_member_id", MemberKind, 26},
		{"management_application_identities", "id", ApplicationIdentityKind, 43},
	} {
		if version < field.since {
			continue
		}
		rows, err := db.Query(ctx, "SELECT "+field.column+" FROM "+field.table)
		if err != nil {
			return err
		}
		var value string
		invalid := 0
		_, err = pgx.ForEachRow(rows, []any{&value}, func() error {
			if value == "" && (field.table == "authentication_requests" || field.table == "console_logins") {
				return nil
			}
			if version < 38 && (field.kind == MemberKind && value == "mbr_root" || field.kind == OrganizationKind && value == "org_system") {
				return nil
			}
			if !validV1ID(value, field.kind) {
				invalid++
			}
			return nil
		})
		if err != nil {
			return err
		}
		if invalid != 0 {
			return fmt.Errorf("incompatible resource IDs in %s.%s: %d noncanonical %s identifiers; upgrade refused", field.table, field.column, invalid, field.kind)
		}
	}
	// PostgreSQL accepts aliases that would change the opaque handle and
	// disconnect it from the exact spelling in protocol and audit documents.
	for _, table := range []string{
		"authentication_sessions", "authentication_requests", "oidc_grants",
		"oidc_access_tokens", "oidc_refresh_tokens", "account_link_requests",
	} {
		var invalid int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'").Scan(&invalid); err != nil {
			return err
		}
		if invalid != 0 {
			return fmt.Errorf("incompatible runtime IDs in %s.id: %d noncanonical UUIDs; upgrade refused", table, invalid)
		}
	}
	return nil
}

// The schema 38 rewrite and the schema 52 reader must reproduce the exact
// associated data used with a textual organization and provider namespace.
func legacyCredentialAAD(label, org, namespace, tenant, client string, revision int64) []byte {
	data, _ := json.Marshal([]string{"MemberID " + label + " credential v1", org, namespace, tenant, client, strconv.FormatInt(revision, 10)})
	return data
}

func applyResourceSchema(ctx context.Context, tx pgx.Tx, sql string, key []byte) error {
	before, after, ok := strings.Cut(sql, "-- Credential reauthentication runs here in the same transaction.")
	if !ok {
		return errors.New("missing provider migration step")
	}
	if _, err := tx.Exec(ctx, before); err != nil {
		return err
	}
	// Authenticate the old namespace before sealing against both native keys.
	for _, kind := range []string{"dingtalk", "feishu"} {
		tenant, label := "corp_id", "DingTalk"
		if kind == "feishu" {
			tenant, label = "tenant_key", "Feishu"
		}
		table := kind + "_applications"
		rows, err := tx.Query(ctx, `SELECT a.organization_id,a.namespace,resource_uuid(a.organization_id,'org'),k.id,a.`+tenant+`,a.client_id,a.revision,a.secret_ciphertext
 FROM `+table+` a JOIN provider_keys k ON k.old_id=a.namespace AND k.type=$1`, kind)
		if err != nil {
			return err
		}
		type credential struct {
			Org, Old               string
			Organization, Provider pgtype.UUID
			Tenant, Client         string
			Revision               int64
			Sealed                 []byte
		}
		credentials, err := pgx.CollectRows(rows, pgx.RowToStructByPos[credential])
		if err != nil {
			return err
		}
		for _, c := range credentials {
			cipher, err := providerCipher(key)
			if err != nil {
				return ErrProviderConfiguration
			}
			// Schema 52 converts V1 organizations and generates provider UUIDv7s
			// before rekeying. Validate both independently of live key scanning.
			if !ResourceUUID(c.Organization.Bytes).isUUIDv7() || !ResourceUUID(c.Provider.Bytes).isUUIDv7() {
				return ErrProviderConfiguration
			}
			aad, err := credentialAAD(kind, OrganizationID{value: c.Organization}, ProviderID{value: c.Provider}, c.Tenant, c.Client, c.Revision)
			if err != nil {
				return err
			}
			original := legacyCredentialAAD(label, c.Org, c.Old, c.Tenant, c.Client, c.Revision)
			plain, err := cipher.Open(nil, nil, c.Sealed, original)
			if err != nil {
				return ErrProviderConfiguration
			}
			sealed := cipher.Seal(nil, nil, plain, aad)
			clear(plain)
			if _, err := tx.Exec(ctx, "UPDATE "+table+" SET secret_ciphertext=$1 WHERE namespace=$2", sealed, c.Old); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(ctx, after)
	return err
}
