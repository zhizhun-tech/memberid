package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// rekeyEventReferences runs once under the maintenance lock, with the manifest
// verified on schema 52 and the schema 53 source reservations still in place.
// Unresolved evidence must never fall through to a coincidentally matching ID.
func rekeyEventReferences(ctx context.Context, tx pgx.Tx, verified *idManifest) error {
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE event_assignments (
        source_id uuid PRIMARY KEY, kind text NOT NULL, target_id uuid UNIQUE NOT NULL
        CHECK (uuid_extract_version(target_id) IS NOT DISTINCT FROM 4)
    ) ON COMMIT DROP`); err != nil {
		return err
	}
	i := 0
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"pg_temp", "event_assignments"},
		[]string{"source_id", "kind", "target_id"}, pgx.CopyFromFunc(func() ([]any, error) {
			for i < len(verified.Mappings) {
				entry := verified.Mappings[i]
				i++
				kind := entry.Kind
				switch kind {
				case "organization", "member", "provider":
				case "application":
					switch entry.Protocol {
					case "oidc":
						kind = "oidcApplication"
					case "saml":
						kind = "samlServiceProvider"
					default:
						continue // Unregistered reservations are not applications.
					}
				default:
					continue
				}
				return []any{ParseRuntimeUUID(entry.UUID), kind, ParseRuntimeUUID(entry.TargetUUID)}, nil
			}
			return nil, nil
		}))
	if err != nil {
		return err
	}
	var mismatch bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
        SELECT FROM event_assignments a FULL JOIN
            (SELECT * FROM resource_ids WHERE kind IN ('organization','member','provider','oidcApplication','samlServiceProvider')) r
            ON r.id=a.source_id AND r.kind=a.kind
        WHERE r.id IS NULL OR a.source_id IS NULL OR EXISTS(SELECT FROM resource_ids WHERE id=a.target_id)
    )`).Scan(&mismatch); err != nil {
		return err
	}
	if mismatch {
		return errInvalidManifest
	}
	_, err = tx.Exec(ctx, `
        -- A retired SAML registration remains readable in its owner's history.
        -- It is excluded from authentication projections by event_client.
        DELETE FROM event_assignments a USING resource_ids r
            WHERE a.source_id=r.id AND r.retired AND r.kind<>'samlServiceProvider';
        UPDATE authentication_events e SET
            organization_uuid=(SELECT target_id FROM event_assignments WHERE source_id=e.organization_uuid AND kind='organization'),
            member_uuid=(SELECT target_id FROM event_assignments WHERE source_id=e.member_uuid AND kind='member'),
            client_uuid=(SELECT target_id FROM event_assignments WHERE source_id=e.client_uuid AND kind IN ('oidcApplication','samlServiceProvider'));
        UPDATE management_events e SET
            organization_uuid=(SELECT target_id FROM event_assignments WHERE source_id=e.organization_uuid AND kind='organization'),
            member_uuid=(SELECT target_id FROM event_assignments WHERE source_id=e.member_uuid AND kind='member'),
            target_uuid=(SELECT target_id FROM event_assignments WHERE source_id=e.target_uuid AND kind=CASE
                WHEN e.action LIKE 'saml.serviceProvider.%' THEN 'samlServiceProvider'
                WHEN e.action LIKE 'oidc.application.%' THEN 'oidcApplication'
                WHEN e.action IN ('provider.configure','provider.delete') THEN 'provider' END);`)
	return err
}
