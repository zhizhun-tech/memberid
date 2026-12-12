package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Report incompatible current keys without including the IDs in operator logs.
func checkResourceIDs(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, version int) error {
	if version < 26 || version >= 52 {
		return nil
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
			if !ValidID(value, field.kind) {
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
	return nil
}

func applyResourceSchema(ctx context.Context, tx pgx.Tx, sql string, key []byte) error {
	before, after, ok := strings.Cut(sql, "-- Credential reauthentication runs here in the same transaction.")
	if !ok {
		return errors.New("missing provider migration step")
	}
	if _, err := tx.Exec(ctx, before); err != nil {
		return err
	}
	// The old and new associated data include the public organization spelling.
	// Only the provider key changes. Authenticate before replacing any ciphertext.
	for _, kind := range []string{"dingtalk", "feishu"} {
		tenant := "corp_id"
		if kind == "feishu" {
			tenant = "tenant_key"
		}
		table := kind + "_applications"
		rows, err := tx.Query(ctx, `SELECT a.organization_id,a.namespace,k.id::text,a.`+tenant+`,a.client_id,a.revision,a.secret_ciphertext
 FROM `+table+` a JOIN provider_keys k ON k.old_id=a.namespace AND k.type=$1`, kind)
		if err != nil {
			return err
		}
		type credential struct {
			Org, Old, ID, Tenant, Client string
			Revision                     int64
			Sealed                       []byte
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
			aad := func(id string) []byte {
				if kind == "dingtalk" {
					return applicationAAD(DingTalkApplication{OrganizationID: c.Org, ProviderID: id, CorpID: c.Tenant, ClientID: c.Client, Revision: c.Revision})
				}
				return feishuAAD(feishuApplication{organizationID: c.Org, Provider: Provider{ID: id, TenantID: c.Tenant, ClientID: c.Client, Revision: c.Revision}})
			}
			plain, err := cipher.Open(nil, nil, c.Sealed, aad(c.Old))
			if err != nil {
				return ErrProviderConfiguration
			}
			sealed := cipher.Seal(nil, nil, plain, aad(c.ID))
			clear(plain)
			if _, err := tx.Exec(ctx, "UPDATE "+table+" SET secret_ciphertext=$1 WHERE namespace=$2", sealed, c.Old); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(ctx, after)
	return err
}
