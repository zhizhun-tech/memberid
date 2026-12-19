package identity

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
)

// IDMigrationSource describes a schema 52 identity before any reassignment.
// A historical, caller-supplied binding may have no RFC UUID version.
type IDMigrationSource struct {
	Encoding    string `json:"encoding"`
	SourceType  string `json:"sourceType,omitempty"`
	UUIDVersion *int   `json:"uuidVersion"`
	Action      string `json:"action"`
}

type IDMigrationEntry struct {
	ResourceMapping
	*IDMigrationSource
	Protocol     string `json:"protocol,omitempty"`
	State        string `json:"state,omitempty"`
	SourceSHA256 string `json:"sourceSha256,omitempty"`
	Collision    bool   `json:"collision,omitempty"`
}

type IDMigrationPlan struct {
	verifiers       []string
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

// Offline planning and export only see the two grants present in schema 52.
const source52ApplicationGrants = "(i.assigned OR i.directory_provisioning)"

// Verifier IDs occupy the shared namespace without becoming resource mappings.
// Project native slots into the schema 52 inventory format. Check aliases on
// legacy sources, but send only UUIDs and validation results to the planner.
const resourceInventory = `
WITH verifier_slots AS (
    SELECT CASE WHEN pg_typeof(verifier_id)='uuid'::regtype THEN $2||verifier_id::text
        ELSE verifier_id::text END AS verifier_id
    FROM oauth_api_verifiers WHERE $1 AND verifier_id IS NOT NULL
), verifier_candidates AS (
    SELECT verifier_id, CASE
        WHEN starts_with(verifier_id,$2) THEN substr(verifier_id,length($2)+1)
        WHEN starts_with(verifier_id,$3) THEN substr(verifier_id,length($3)+1)
        ELSE verifier_id END AS candidate
    FROM verifier_slots
), verifiers AS (
    SELECT verifier_id, CASE WHEN pg_input_is_valid(candidate,'uuid') THEN candidate::uuid
        ELSE resource_uuid(candidate,'app') END AS id
    FROM verifier_candidates
), resources(kind,id,protocol,state,source_type,source_context) AS (
    SELECT 'organization',id,'',status,'',CASE WHEN $4 THEN jsonb_build_array(lifecycle_revision) END FROM organizations
    UNION ALL SELECT 'member',id,'',CASE WHEN $1 AND (manual_block OR external_departure OR ` + feishuDeparture + `)
        THEN 'blocked' ELSE 'active' END,'',CASE WHEN $4 THEN jsonb_build_array(organization_id,eligibility_revision) END FROM members m
    UNION ALL SELECT 'member',root_member_id,'','reservedRoot','',NULL FROM installation_identities r
        WHERE $4 AND NOT EXISTS (SELECT FROM members WHERE id=r.root_member_id)
    UNION ALL SELECT 'authenticationFactor',id,'',status,type,
        CASE WHEN $4 THEN jsonb_build_array(organization_id,provider_id) END FROM authentication_factors
    UNION ALL SELECT 'applicationIdentity',id,'oidc',CASE WHEN ` + source52ApplicationGrants + ` THEN 'assigned' ELSE 'unassigned' END,'',
        CASE WHEN $4 THEN jsonb_build_array(organization_id,client_id,revision) END
        FROM management_application_identities i
    UNION ALL SELECT 'apiResource',id,'oauth',CASE WHEN enabled THEN 'enabled' ELSE 'disabled' END,'',
        CASE WHEN $4 THEN jsonb_build_array(owner_organization_id,revision) END FROM oauth_api_resources
    UNION ALL SELECT 'application',client_id,'oidc','registered','',
        CASE WHEN $4 THEN jsonb_build_array(owner_organization_id,system,enabled,revision) END FROM oidc_clients
    UNION ALL SELECT 'application',id,'saml',CASE WHEN retired_at IS NULL THEN 'registered' ELSE 'retired' END,'',
        CASE WHEN $4 THEN jsonb_build_array(organization_id,revision) END FROM saml_service_providers
    UNION ALL SELECT 'application',a.id,'','reserved','',NULL FROM application_ids a
        WHERE NOT EXISTS (SELECT FROM oidc_clients WHERE client_id=a.id)
          AND NOT EXISTS (SELECT FROM saml_service_providers WHERE id=a.id)
    UNION ALL SELECT 'provider',id,'',CASE WHEN deleted_at IS NULL THEN 'registered' ELSE 'deleted' END,type,
        CASE WHEN $4 THEN jsonb_build_array(organization_id) END FROM authentication_providers WHERE $1
    UNION ALL SELECT 'binding',id,'',CASE WHEN source_deleted THEN 'sourceDeleted' ELSE status END,factor_type,
        CASE WHEN $4 THEN jsonb_build_array(organization_id,member_id,authentication_factor_id,provider_id) END FROM member_auth_factor_bindings WHERE $1
    UNION ALL SELECT 'apiDelegation',id,'oauth',CASE WHEN withdrawn THEN 'withdrawn' ELSE 'registered' END,'',
        CASE WHEN $4 THEN jsonb_build_array(organization_id,client_id,source_id,target_id,revision) END FROM oauth_api_delegations WHERE $1
), inventory AS (
    SELECT *,false AS invalid_verifier FROM resources
    UNION ALL SELECT 'verifier',id,'','','',NULL,uuid_extract_version(id) IS DISTINCT FROM 4
        OR verifier_id IS DISTINCT FROM $2||id::text FROM verifiers
)
SELECT kind,coalesce(id::text,''),protocol,state,source_type,uuid_extract_version(id),
       count(*) OVER (PARTITION BY id)>1,invalid_verifier,
       coalesce(encode(sha256(convert_to(source_context::text,'UTF8')),'hex'),'')
FROM inventory ORDER BY id,kind COLLATE "C",protocol COLLATE "C"`

//go:embed id_migration_checks.sql
var idMigrationChecks string

// PlanIDMigration inspects the 0.6.0 source without
// opening the database for normal service. Only schema 52 can be reassigned.
func PlanIDMigration(ctx context.Context, databaseURL string, console *ConsoleReference, extended bool) (IDMigrationPlan, error) {
	mode := basicInventory
	if extended {
		mode = extendedInventory
	}
	plan := IDMigrationPlan{Mappings: []IDMigrationEntry{}}
	err := maintenanceSnapshot(ctx, databaseURL, func(tx pgx.Tx) error {
		db, err := databasePlan(ctx, tx)
		if err != nil {
			return err
		}
		if db.CurrentVersion != manifestSchema {
			return ErrSchemaRequired
		}
		plan.SchemaVersion = db.CurrentVersion
		return plan.readInventory(ctx, tx, console, mode)
	})
	if err != nil {
		return IDMigrationPlan{}, err
	}
	return plan, nil
}

type inventoryMode int

const (
	basicInventory inventoryMode = iota
	extendedInventory
	manifestInventory
)

// A manifest also needs protected installation reservations, the identities
// of occupied verifier slots and a fingerprint of ownership and revisions.
// Only the inventory fields are returned to the existing report commands.
func (plan *IDMigrationPlan) readInventory(ctx context.Context, tx pgx.Tx, console *ConsoleReference, mode inventoryMode) error {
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
	rows, err := tx.Query(ctx, resourceInventory, mode != basicInventory, VerifierPrefix, DelegationClientPrefix, mode == manifestInventory)
	if err != nil {
		return err
	}
	defer rows.Close()
	var lastCollision string
	for rows.Next() {
		var entry IDMigrationEntry
		var source IDMigrationSource
		var invalidVerifier bool
		if err := rows.Scan(&entry.Kind, &entry.UUID, &entry.Protocol, &entry.State, &source.SourceType,
			&source.UUIDVersion, &entry.Collision, &invalidVerifier, &entry.SourceSHA256); err != nil {
			return err
		}
		if entry.Collision && entry.UUID != "" && entry.UUID != lastCollision {
			plan.Blockers["uuidCollisions"]++
			lastCollision = entry.UUID
		}
		if entry.Kind == "verifier" {
			plan.Review["verifierIdentifiers"]++
			if mode == manifestInventory {
				plan.verifiers = append(plan.verifiers, entry.UUID)
			}
			if invalidVerifier {
				plan.Blockers["invalidVerifierIDs"]++
			}
			continue
		}
		if !entry.mapSource(&source) {
			plan.Blockers["invalidResourceUUIDs"]++
			continue
		}
		if mode != basicInventory {
			entry.IDMigrationSource = &source
			if entry.Kind == "binding" && (source.UUIDVersion == nil || *source.UUIDVersion != 4 && *source.UUIDVersion != 7) {
				plan.Review["legacyBindingUUIDs"]++
			}
		} else if entry.Kind != "application" {
			entry.Protocol, entry.State = "", ""
		}
		plan.Mappings = append(plan.Mappings, entry)
	}
	return rows.Err()
}

func (entry *IDMigrationEntry) mapSource(source *IDMigrationSource) bool {
	source.Action = "rekey"
	switch entry.Kind {
	case "provider", "binding", "apiDelegation":
		if entry.Kind != "binding" && (source.UUIDVersion == nil || *source.UUIDVersion != 7) {
			return false
		}
		source.Encoding = "uuid"
		entry.ID = entry.UUID
		if source.UUIDVersion != nil && *source.UUIDVersion == 4 {
			source.Action = "retain"
		}
	default:
		mapping, err := MapResourceUUID(entry.Kind, entry.UUID)
		if err != nil {
			return false
		}
		source.Encoding = "prefixed"
		entry.ID = mapping.ID
		if entry.State == "reserved" {
			source.Action = "retain"
		}
	}
	return true
}

func (plan *IDMigrationPlan) checkConsole(ctx context.Context, tx pgx.Tx, ref ConsoleReference) error {
	key := parseResource[OIDCApplication](ref.ClientID, source52)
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
