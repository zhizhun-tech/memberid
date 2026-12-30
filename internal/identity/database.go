package identity

import (
	"context"
	_ "embed"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep this base definition and the schema 52 scripts frozen for the offline planner fixtures.
//
//go:embed schema.sql
var initialSchema string

var schema52 = resourceCodec + "\n" + initialSchema + "\n" + resourceConstraints

type Store struct {
	pool                 *pgxpool.Pool
	systemOrganizationID string
	rootMemberID         string
}

func (store *Store) SystemOrganizationID() string { return store.systemOrganizationID }
func (store *Store) RootMemberID() string         { return store.rootMemberID }

var ErrDatabaseConfiguration = errors.New("invalid database connection settings")

// Initialize only applies the initial schema to an explicitly selected empty database.
func Initialize(ctx context.Context, databaseURL string) error {
	return initialize(ctx, databaseURL, nil)
}

// InitializeWithRoot provisions the initial administrator in the schema
// transaction. A successful password file write is required before commit.
func InitializeWithRoot(ctx context.Context, databaseURL string, savePassword func(string) error) error {
	if savePassword == nil {
		return ErrInvalid
	}
	return initialize(ctx, databaseURL, savePassword)
}

func initialize(ctx context.Context, databaseURL string, savePassword func(string) error) error {
	if strings.TrimSpace(databaseURL) == "" {
		return ErrDatabaseConfiguration
	}
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return ErrDatabaseConfiguration
	}
	config.RuntimeParams["search_path"] = "public"
	if config.ConnectTimeout == 0 {
		config.ConnectTimeout = 5 * time.Second
	}
	connection, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return err
	}
	defer connection.Close(context.Background())
	return pgx.BeginFunc(ctx, connection, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, "SELECT pg_advisory_xact_lock(782348912)"); err != nil {
			return err
		}
		var populated bool
		err := transaction.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg_%')").Scan(&populated)
		if err != nil {
			return err
		}
		if populated {
			return ErrDatabaseNotEmpty
		}
		if _, err = transaction.Exec(ctx, schema52+"\n"+fresh53+"\n"+upgrade54+"\n"+upgrade55+"\n"+upgrade56+"\n"+upgrade57+"\n"+upgrade58+"\n"+upgrade59+"\n"+upgrade60+"\n"+upgrade61+"\n"+upgrade62+"\n"+upgrade63); err != nil {
			return err
		}
		var installedVersion int
		if err := transaction.QueryRow(ctx, "SELECT version FROM memberid_schema").Scan(&installedVersion); err != nil {
			return err
		}
		system, err := insertOrganization(ctx, transaction, "System organization")
		if err != nil {
			return err
		}
		member, err := newResourceKey[Member]()
		if err != nil {
			return err
		}
		org := system.ID
		if err := reserveInstallationIdentities(ctx, transaction, keyOf[Organization](org), member); err != nil {
			return err
		}
		rootID := ""
		if savePassword != nil {
			if err := provisionRoot(ctx, transaction, keyOf[Organization](org), member, savePassword); err != nil {
				return err
			}
			rootID = member.String()
		} else if _, err := transaction.Exec(ctx, "INSERT INTO resource_ids(id,kind,retired) VALUES($1,'member',true)", member); err != nil {
			// Even without a root account, the installation owns this ID.
			return err
		}
		return managementEvent(ctx, transaction, OperatorPrincipal(), org, rootID, "database.initialize",
			map[string]any{"schemaVersion": installedVersion, "rootProvisioned": rootID != ""}, nil)
	})
}

func Open(ctx context.Context, databaseURL string) (*Store, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, ErrDatabaseConfiguration
	}
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, ErrDatabaseConfiguration
	}
	config.ConnConfig.RuntimeParams["search_path"] = "public"
	config.AfterConnect = func(ctx context.Context, connection *pgx.Conn) error {
		var locked bool
		if err := connection.QueryRow(ctx, "SELECT pg_try_advisory_lock_shared($1,$2)", databaseMaintenanceNamespace, databaseMaintenanceLock).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return ErrDatabaseBusy
		}
		return nil
	}
	if config.ConnConfig.ConnectTimeout == 0 {
		config.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	var version int
	if err = pool.QueryRow(ctx, "SELECT version FROM memberid_schema").Scan(&version); err != nil || version != SchemaVersion {
		pool.Close()
		var postgresError *pgconn.PgError
		if err == nil || errors.Is(err, pgx.ErrNoRows) || errors.As(err, &postgresError) && postgresError.Code == "42P01" {
			return nil, ErrSchemaRequired
		}
		return nil, err
	}
	store := &Store{pool: pool}
	if err := pool.QueryRow(ctx, "SELECT s.organization_id,r.root_member_id FROM installation_identities r JOIN organization_login_slugs s USING(slug) WHERE s.slug='system'").Scan(ScanKey[Organization](&store.systemOrganizationID), ScanKey[Member](&store.rootMemberID)); err != nil {
		pool.Close()
		return nil, err
	}
	return store, nil
}

func (store *Store) Close() { store.pool.Close() }

func storageError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "23505":
			return ErrConflict
		case "23503", "23514", "23502":
			return ErrInvalid
		}
	}
	return err
}
