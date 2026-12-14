package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// rebindProviderCredentials runs under the upgrade's maintenance and table
// locks, before any source IDs change. The caller must rewrite the referenced
// keys in the same transaction and roll back on any failure.
func rebindProviderCredentials(ctx context.Context, tx pgx.Tx, installation IDManifestInstallation, reviewed, providerKey []byte) error {
	manifest, _, err := matchIDManifest(ctx, tx, installation, "verify", reviewed)
	if err != nil {
		return err
	}
	return applyProviderCredentials(ctx, tx, manifest, providerKey)
}

func applyProviderCredentials(ctx context.Context, tx pgx.Tx, manifest *idManifest, providerKey []byte) error {
	cipher, err := providerCipher(providerKey)
	if err != nil {
		return ErrProviderConfiguration
	}

	organizations := make(map[string]OrganizationID)
	providers := make(map[string]idAssignment)
	for _, row := range manifest.Mappings {
		switch row.Kind {
		case "organization":
			organizations[row.UUID] = OrganizationID{value: ParseRuntimeUUID(row.TargetUUID)}
		case "provider":
			if row.State == "registered" {
				providers[row.UUID] = row
			}
		}
	}

	// Source and destination are native UUIDs. Neither should pass through
	// the live parser, whose accepted UUID version changes at cutover.
	type credential struct {
		Organization, Provider pgtype.UUID
		Tenant, Client         string
		Revision               int64
		Sealed                 []byte
	}
	for _, source := range []struct{ kind, tenant string }{{"dingtalk", "corp_id"}, {"feishu", "tenant_key"}} {
		table := source.kind + "_applications"
		rows, err := tx.Query(ctx, "SELECT organization_id,provider_id,"+source.tenant+",client_id,revision,secret_ciphertext FROM "+table+" FOR UPDATE")
		if err != nil {
			return err
		}
		credentials, err := pgx.CollectRows(rows, pgx.RowToStructByPos[credential])
		if err != nil {
			return err
		}
		for _, c := range credentials {
			assignment, ok := providers[c.Provider.String()]
			if !ok || assignment.SourceType != source.kind {
				return errInvalidManifest
			}
			oldAAD, err := credentialAAD(source.kind, OrganizationID{value: c.Organization}, ProviderID{value: c.Provider}, c.Tenant, c.Client, c.Revision)
			if err != nil {
				return err
			}
			org := organizations[c.Organization.String()]
			provider := ProviderID{value: ParseRuntimeUUID(assignment.TargetUUID)}
			newAAD, err := credentialAAD(source.kind, org, provider, c.Tenant, c.Client, c.Revision)
			if err != nil {
				return err
			}
			plain, err := cipher.Open(nil, nil, c.Sealed, oldAAD)
			if err != nil {
				return ErrProviderConfiguration
			}
			sealed := cipher.Seal(nil, nil, plain, newAAD)
			clear(plain)
			tag, err := tx.Exec(ctx, "UPDATE "+table+" SET secret_ciphertext=$1 WHERE provider_id=$2 AND organization_id=$3", sealed, c.Provider, c.Organization)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errStaleManifest
			}
			delete(providers, c.Provider.String())
		}
	}
	if len(providers) != 0 {
		return errStaleManifest
	}

	// Client-held selections authenticate both old UUIDs and must never be
	// resealed. Rotate in-flight checks without dropping departure barriers.
	_, err = tx.Exec(ctx, "UPDATE dingtalk_provisioning_guards SET verification_id=gen_random_uuid()")
	return err
}
