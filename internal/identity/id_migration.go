package identity

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
)

type IDMigrationEntry struct {
	ResourceMapping
	Protocol  string `json:"protocol,omitempty"`
	State     string `json:"state,omitempty"`
	Collision bool   `json:"collision,omitempty"`
}

type IDMigrationPlan struct {
	SchemaVersion   int                `json:"schemaVersion"`
	Mappings        []IDMigrationEntry `json:"mappings"`
	Blockers        map[string]int64   `json:"blockers"`
	Review          map[string]int64   `json:"review"`
	ConsoleClientID string             `json:"consoleClientId,omitempty"`
}

type ConsoleReference struct {
	ClientID string
	Origin   string
}

const resourceInventory = `
WITH resources(kind,id,protocol,state) AS (
    SELECT 'organization',id,'','' FROM organizations
    UNION ALL SELECT 'member',id,'','' FROM members
    UNION ALL SELECT 'authenticationFactor',id,'','' FROM authentication_factors
    UNION ALL SELECT 'applicationIdentity',id,'','' FROM management_application_identities
    UNION ALL SELECT 'apiResource',id,'','' FROM oauth_api_resources
    UNION ALL SELECT 'application',client_id,'oidc','registered' FROM oidc_clients
    UNION ALL SELECT 'application',id,'saml',CASE WHEN retired_at IS NULL THEN 'registered' ELSE 'retired' END
        FROM saml_service_providers
    UNION ALL SELECT 'application',a.id,'','reserved' FROM application_ids a
        WHERE NOT EXISTS (SELECT FROM oidc_clients WHERE client_id=a.id)
          AND NOT EXISTS (SELECT FROM saml_service_providers WHERE id=a.id)
)
SELECT kind,id::text,protocol,state FROM resources ORDER BY id,kind COLLATE "C",protocol COLLATE "C"`

//go:embed id_migration_checks.sql
var idMigrationChecks string

// PlanIDMigration reads resource keys and dependencies in one snapshot. It
// never allocates IDs, consumes protocol state or resolves external accounts.
func (store *Store) PlanIDMigration(ctx context.Context, console *ConsoleReference) (IDMigrationPlan, error) {
	plan := IDMigrationPlan{SchemaVersion: SchemaVersion, Mappings: []IDMigrationEntry{}}
	err := pgx.BeginTxFunc(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, idMigrationChecks).Scan(&plan.Blockers, &plan.Review); err != nil {
			return err
		}
		for key, count := range plan.Blockers {
			if count == 0 {
				delete(plan.Blockers, key)
			}
		}
		if console == nil {
			plan.Review["consoleConfigurationUnchecked"] = 1
		} else if err := plan.checkConsole(ctx, tx, *console); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, resourceInventory)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var kind, uuid string
			var entry IDMigrationEntry
			if err := rows.Scan(&kind, &uuid, &entry.Protocol, &entry.State); err != nil {
				return err
			}
			entry.ResourceMapping, err = MapResourceUUID(kind, uuid)
			if err != nil {
				plan.Blockers["invalidResourceUUIDs"]++
				continue
			}
			if n := len(plan.Mappings); n > 0 && plan.Mappings[n-1].UUID == uuid {
				previous := &plan.Mappings[n-1]
				if !previous.Collision {
					plan.Blockers["uuidCollisions"]++
				}
				previous.Collision, entry.Collision = true, true
			}
			plan.Mappings = append(plan.Mappings, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return IDMigrationPlan{}, err
	}
	return plan, nil
}

func (plan *IDMigrationPlan) checkConsole(ctx context.Context, tx pgx.Tx, ref ConsoleReference) error {
	key := ParseKey[OIDCApplication](ref.ClientID)
	var matched bool
	if key.Valid() && ref.Origin != "" {
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM oidc_clients WHERE client_id=$1 AND enabled AND system
 AND registration->>'subjectKind'='member' AND login_organization_id IS NULL AND registration->'redirect_uris' ? $2)`,
			key, ref.Origin+"/auth/callback").Scan(&matched)
		if err != nil {
			return err
		}
	}
	if matched {
		plan.ConsoleClientID = ref.ClientID
	} else {
		plan.Blockers["consoleClientMismatch"] = 1
	}
	return nil
}
