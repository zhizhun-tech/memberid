package identity

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const SchemaVersion = 63

// The two-int key space is separate from existing bigint initialization,
// administration and worker locks. MID identifies this maintenance namespace.
const databaseMaintenanceNamespace int32 = 0x4d4944
const databaseMaintenanceLock int32 = 1

var ErrDatabaseBusy = errors.New("database maintenance requires all other database clients to be stopped")
var ErrUpgradeUnsupported = errors.New("unsupported database upgrade; first supported baseline is schema 26")

//go:embed migrations/0027_upgrade_history.sql
var upgrade27 string

//go:embed migrations/0028_feishu_memberships.sql
var upgrade28 string

//go:embed migrations/0029_oidc_clients.sql
var upgrade29 string

//go:embed migrations/0030_organization_login_slugs.sql
var upgrade30 string

//go:embed migrations/0031_oidc_client_owners.sql
var upgrade31 string

//go:embed migrations/0032_generated_application_ids.sql
var upgrade32 string

//go:embed migrations/0033_oidc_publication.sql
var upgrade33 string

//go:embed migrations/0034_oidc_organization_scope.sql
var upgrade34 string

//go:embed migrations/0035_shared_saml.sql
var upgrade35 string

//go:embed migrations/0036_provider_login_names.sql
var upgrade36 string

//go:embed migrations/0037_enrollment_keys.sql
var upgrade37 string

//go:embed migrations/0038_installation_ids.sql
var upgrade38 string

//go:embed migrations/0039_oidc_audiences.sql
var upgrade39 string

//go:embed migrations/0040_oidc_sign_in_policies.sql
var upgrade40 string

//go:embed migrations/0041_deleted_source_bindings.sql
var upgrade41 string

//go:embed migrations/0042_session_members.sql
var upgrade42 string

//go:embed migrations/0043_management_application_identities.sql
var upgrade43 string

//go:embed migrations/0044_management_application_tokens.sql
var upgrade44 string

//go:embed migrations/0045_directory_provisioning.sql
var upgrade45 string

//go:embed migrations/0046_dingtalk_provisioning_guards.sql
var upgrade46 string

//go:embed migrations/0047_provider_admission.sql
var upgrade47 string

//go:embed migrations/0048_self_service_username.sql
var upgrade48 string

//go:embed migrations/0049_saml_organization_approvals.sql
var upgrade49 string

//go:embed migrations/0050_saml_username_templates.sql
var upgrade50 string

//go:embed migrations/0051_saml_username_policy.sql
var upgrade51 string

//go:embed migrations/0052_oauth_api_resources.sql
var upgrade52 string

//go:embed migrations/0052_resource_ids.sql
var resourceUpgrade string

//go:embed migrations/0052_resource_codec.sql
var resourceCodec string

//go:embed migrations/0052_resource_constraints.sql
var resourceConstraints string

//go:embed migrations/0053_resource_ids.sql
var resourceRegistry string

//go:embed migrations/0053_event_references.sql
var eventReferences string

//go:embed migrations/0053_uuid_contract.sql
var uuidContract string

//go:embed migrations/0053_uuid_checks.sql
var uuidChecks string

//go:embed migrations/0053_rekey_prepare.sql
var rekeyPrepare string

//go:embed migrations/0053_rekey_apply.sql
var rekeyApply string

//go:embed migrations/0054_member_directory_read.sql
var directory54 string

//go:embed migrations/0054_member_lifecycle.sql
var lifecycle54 string

//go:embed migrations/0055_api_verifiers.sql
var upgrade55 string

//go:embed migrations/0056_directory.sql
var upgrade56 string

//go:embed migrations/0057_access.sql
var upgrade57 string

//go:embed migrations/0058_api_scope_eligibility.sql
var apiScope58 string

//go:embed migrations/0058_enrollment_directory.sql
var enrollment58 string

var upgrade58 = apiScope58 + "\n" + enrollment58

//go:embed migrations/0059_operator_clients.sql
var operator59 string

//go:embed migrations/0059_directory_grants.sql
var directory59 string

var upgrade59 = directory59 + "\n" + operator59

//go:embed migrations/0060_service_accounts.sql
var upgrade60 string

//go:embed migrations/0061_delegated_consent.sql
var upgrade61 string

//go:embed migrations/0062_browser_sign_ins.sql
var upgrade62 string

//go:embed migrations/0063_directory_sync.sql
var upgrade63 string

var upgrade54 = directory54 + "\n" + lifecycle54

// The historical decoder is isolated from live, generated UUID projections.
var registrySchema = strings.Join([]string{resourceRegistry, eventReferences, uuidContract}, "\n")
var fresh53 = registrySchema + "\n" + uuidChecks
var upgrade53 = strings.Join([]string{registrySchema, rekeyPrepare, rekeyApply, uuidChecks}, "\n")

type DatabasePlan struct {
	CurrentVersion  int  `json:"currentVersion"`
	TargetVersion   int  `json:"targetVersion"`
	Supported       bool `json:"supported"`
	UpgradeRequired bool `json:"upgradeRequired"`
}

type UpgradeBackup struct {
	ID     string `json:"backupId"`
	SHA256 string `json:"backupSha256"`
}

type UpgradePreparation struct {
	Issuer          string
	ReviewDirectory func(DirectoryPreflight) error
	Cutover         *IDCutover
	ProviderKey     []byte
	Backup          UpgradeBackup
	OIDCClients     []OIDCClientRegistration
	ApplicationIDs  []ApplicationIDAssignment
}

type UpgradeResult struct {
	DatabasePlan
	Upgraded  bool                      `json:"upgraded"`
	Directory *DirectoryMigrationCounts `json:"directory,omitempty"`
	UpgradeBackup
}

func maintenanceConnection(ctx context.Context, databaseURL string) (*pgx.Conn, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, ErrDatabaseConfiguration
	}
	c, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return nil, ErrDatabaseConfiguration
	}
	c.RuntimeParams["search_path"] = "public"
	c.RuntimeParams["application_name"] = "memberid-database-upgrade"
	if c.ConnectTimeout == 0 {
		c.ConnectTimeout = 5 * time.Second
	}
	return pgx.ConnectConfig(ctx, c)
}

func maintenanceSnapshot(ctx context.Context, databaseURL string, inspect func(pgx.Tx) error) error {
	c, err := maintenanceConnection(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer c.Close(context.Background())
	return pgx.BeginTxFunc(ctx, c, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock_shared($1,$2)", databaseMaintenanceNamespace, databaseMaintenanceLock).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return ErrDatabaseBusy
		}
		return inspect(tx)
	})
}

func databasePlan(ctx context.Context, db queryer) (DatabasePlan, error) {
	plan := DatabasePlan{TargetVersion: SchemaVersion}
	var count int
	if err := db.QueryRow(ctx, "SELECT count(*),coalesce(min(version),0) FROM memberid_schema").Scan(&count, &plan.CurrentVersion); err != nil {
		return plan, err
	}
	if count != 1 {
		return plan, ErrSchemaRequired
	}
	// Development builds after 0.17.0 retired member_departures while
	// still reporting 62. Fresh installations have no migration receipt.
	if plan.CurrentVersion == 62 {
		var released bool
		err := db.QueryRow(ctx, `SELECT to_regclass('public.member_departures') IS NOT NULL AND NOT EXISTS (
			SELECT FROM database_upgrades WHERE to_version=62 AND (from_version<>61 OR migration_sha256<>$1))`,
			fmt.Sprintf("%x", sha256.Sum256([]byte(upgrade62)))).Scan(&released)
		if err != nil {
			return plan, err
		}
		if !released {
			return plan, errors.New("schema 62 differs from the released definition: preserve the installation and review its upgrade history")
		}
	}
	plan.Supported = plan.CurrentVersion >= 26 && plan.CurrentVersion <= SchemaVersion
	// Frozen sources need a stable 52 checkpoint for offline planning. Never
	// generate a second, unreviewed set of targets during the upgrade.
	if plan.Supported && plan.CurrentVersion < manifestSchema && SchemaVersion > manifestSchema {
		plan.TargetVersion = manifestSchema
	}
	plan.UpgradeRequired = plan.CurrentVersion != plan.TargetVersion
	return plan, nil
}

func groupScopeConflict(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return fmt.Errorf("OIDC clients %q use the reserved groups evidenceScope. Rename the custom scope on the existing version, update its consumers and retry the upgrade", ids)
}

// Check the source registry before any migration, including disabled clients.
// Schemas 26–28 supply their registry through the installation backup.
func checkGroupScope(ctx context.Context, db queryer, version int) error {
	if version < 29 || version >= 54 {
		return nil
	}
	var ids []string
	if err := db.QueryRow(ctx, "SELECT ARRAY(SELECT client_id::text FROM oidc_clients WHERE registration->>'evidenceScope'='groups' ORDER BY client_id)").Scan(&ids); err != nil {
		return err
	}
	return groupScopeConflict(ids)
}

// InspectDatabase reads the version without initializing or modifying the database.
func InspectDatabase(ctx context.Context, databaseURL string) (DatabasePlan, error) {
	c, err := maintenanceConnection(ctx, databaseURL)
	if err != nil {
		return DatabasePlan{}, err
	}
	defer c.Close(context.Background())
	var locked bool
	if err := c.QueryRow(ctx, "SELECT pg_try_advisory_lock_shared($1,$2)", databaseMaintenanceNamespace, databaseMaintenanceLock).Scan(&locked); err != nil {
		return DatabasePlan{}, err
	}
	if !locked {
		return DatabasePlan{}, ErrDatabaseBusy
	}
	plan, err := databasePlan(ctx, c)
	if err == nil && SchemaVersion >= 52 {
		err = checkResourceIDs(ctx, c, plan.CurrentVersion)
	}
	if err == nil && plan.UpgradeRequired {
		err = checkGroupScope(ctx, c, plan.CurrentVersion)
	}
	return plan, err
}

func requireStoppedClients(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
		return err
	}
	var busy bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND pid<>pg_backend_pid() AND (backend_type='client backend' OR backend_type IS NULL))`).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return ErrDatabaseBusy
	}
	return nil
}

// UpgradeDatabase holds write-excluding table locks while the caller creates a
// consistent database/configuration backup. No SQL changes commit without it.
// The callback must fail if the protected files change while being copied.
func UpgradeDatabase(ctx context.Context, databaseURL string, prepare func(context.Context, string, int) (UpgradePreparation, error)) (UpgradeResult, error) {
	var result UpgradeResult
	c, err := maintenanceConnection(ctx, databaseURL)
	if err != nil {
		return result, err
	}
	defer c.Close(context.Background())
	err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1,$2)", databaseMaintenanceNamespace, databaseMaintenanceLock).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return ErrDatabaseBusy
		}
		plan, err := databasePlan(ctx, tx)
		if err != nil {
			return err
		}
		result.DatabasePlan = plan
		if !plan.Supported {
			return ErrUpgradeUnsupported
		}
		if !plan.UpgradeRequired {
			return nil
		}
		if prepare == nil {
			return errors.New("a consistent recovery backup is required")
		}
		var serverVersion int
		if err := tx.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&serverVersion); err != nil {
			return err
		}
		if serverVersion < 180000 || serverVersion >= 190000 {
			return errors.New("database upgrade requires PostgreSQL 18")
		}
		if err := requireStoppedClients(ctx, tx); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, name := range names {
			if _, err := tx.Exec(ctx, "LOCK TABLE "+pgx.Identifier{"public", name}.Sanitize()+" IN SHARE MODE NOWAIT"); err != nil {
				return err
			}
		}
		if SchemaVersion >= 52 {
			if err := checkResourceIDs(ctx, tx, plan.CurrentVersion); err != nil {
				return err
			}
		}
		if err := checkGroupScope(ctx, tx, plan.CurrentVersion); err != nil {
			return err
		}
		var snapshot string
		if err := tx.QueryRow(ctx, "SELECT pg_export_snapshot()").Scan(&snapshot); err != nil {
			return err
		}
		prepared, err := prepare(ctx, snapshot, plan.CurrentVersion)
		if err != nil {
			return err
		}
		if SchemaVersion >= 52 && plan.CurrentVersion < 29 {
			var conflicts []string
			for _, registration := range prepared.OIDCClients {
				if registration.Client.EvidenceScope == "groups" {
					conflicts = append(conflicts, registration.Client.ID)
				}
				if !validV1ID(registration.Client.ID, ApplicationKind) {
					return errors.New("incompatible OIDC client ID in legacy client file, upgrade refused")
				}
			}
			if err := groupScopeConflict(conflicts); err != nil {
				return err
			}
		}
		receipt := prepared.Backup
		digest, err := hex.DecodeString(receipt.SHA256)
		if err != nil || len(digest) != 32 || receipt.ID == "" {
			return errors.New("invalid recovery backup receipt")
		}
		// Block schema-26 startup's version read before the final client check.
		// A late old process sees the new version only after commit and refuses startup.
		if _, err := tx.Exec(ctx, "LOCK TABLE memberid_schema IN ACCESS EXCLUSIVE MODE NOWAIT"); err != nil {
			return err
		}
		if err := requireStoppedClients(ctx, tx); err != nil {
			return err
		}
		var inventory DirectoryPreflight
		if plan.CurrentVersion < 59 && plan.TargetVersion >= 59 {
			inventory, err = inspectDirectoryUpgrade(ctx, tx, plan.CurrentVersion, prepared)
			if err != nil {
				return err
			}
		}
		if err := applyDatabaseMigrations(ctx, tx, plan.CurrentVersion, plan.TargetVersion, prepared); err != nil {
			return err
		}
		if inventory.SchemaVersion != 0 {
			result.Directory, err = migrateDirectory(ctx, tx, inventory)
			if err != nil {
				return err
			}
		}
		result.Upgraded, result.UpgradeBackup = true, receipt
		result.CurrentVersion, result.UpgradeRequired = plan.TargetVersion, false
		return nil
	})
	if err != nil {
		return UpgradeResult{}, err
	}
	return result, nil
}

func applyDatabaseMigrations(ctx context.Context, tx pgx.Tx, from, to int, prepared UpgradePreparation) error {
	for _, migration := range []struct {
		from, to int
		sql      string
	}{{26, 27, upgrade27}, {27, 28, upgrade28}, {28, 29, upgrade29}, {29, 30, upgrade30}, {30, 31, upgrade31}, {31, 32, upgrade32}, {32, 33, upgrade33}, {33, 34, upgrade34}, {34, 35, upgrade35}, {35, 36, upgrade36}, {36, 37, upgrade37}, {37, 38, upgrade38 + "\n" + installationIdentitySchema}, {38, 39, upgrade39}, {39, 40, upgrade40}, {40, 41, upgrade41}, {41, 42, upgrade42}, {42, 43, upgrade43}, {43, 44, upgrade44}, {44, 45, upgrade45}, {45, 46, upgrade46}, {46, 47, upgrade47}, {47, 48, upgrade48}, {48, 49, upgrade49}, {49, 50, upgrade50}, {50, 51, upgrade51}, {51, 52, strings.Join([]string{upgrade52, resourceCodec, resourceUpgrade, resourceConstraints}, "\n")},
		{52, 53, upgrade53},
		{53, 54, upgrade54},
		{54, 55, upgrade55},
		{55, 56, upgrade56},
		{56, 57, upgrade57},
		{57, 58, upgrade58},
		{58, 59, upgrade59},
		{59, 60, upgrade60},
		{60, 61, upgrade61},
		{61, 62, upgrade62},
		{62, 63, upgrade63},
	} {
		if migration.from < from || migration.to > to {
			continue
		}
		if migration.to == 32 {
			if from < 29 {
				if err := importOIDCClients(ctx, tx, prepared.OIDCClients); err != nil {
					return err
				}
			}
			if err := stageApplicationIDs(ctx, tx, prepared.ApplicationIDs); err != nil {
				return err
			}
		}
		var systemID, rootID string
		var err error
		if migration.to == 38 {
			systemID, rootID, err = stageInstallationIDs(ctx, tx, prepared.ProviderKey)
			if err != nil {
				return err
			}
		}
		if migration.to == 52 {
			if err := applyResourceSchema(ctx, tx, migration.sql, prepared.ProviderKey); err != nil {
				return err
			}
		} else if migration.to == 53 {
			if err := applyIDCutover(ctx, tx, prepared); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, migration.sql); err != nil {
			return err
		}
		if migration.to == 38 {
			if err := reserveInstallationIdentities(ctx, tx, systemID, rootID); err != nil {
				return err
			}
		}
		migrationHash := sha256.Sum256([]byte(migration.sql))
		if _, err := tx.Exec(ctx, "INSERT INTO database_upgrades(from_version,to_version,migration_sha256,backup_id,backup_sha256) VALUES($1,$2,$3,$4,$5)", migration.from, migration.to, hex.EncodeToString(migrationHash[:]), prepared.Backup.ID, prepared.Backup.SHA256); err != nil {
			return err
		}
	}
	return nil
}
