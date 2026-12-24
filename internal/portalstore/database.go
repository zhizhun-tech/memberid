// Package portalstore owns only the Admin Portal BFF database. It needs no
// identity store connection, installation configuration or issuer credentials.
package portalstore

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed 0001_portal.sql
var baseline string

//go:embed 0002_accounts.sql
var browserAccounts string

// Append one SQL step per target. The index plus one is the independent
// BFF schema version, including the original definition at version 1.
var steps = []string{baseline, browserAccounts}

func SchemaVersion() int { return len(steps) }

type settings struct {
	Runtime string `json:"runtimeRole"`
	Core    string `json:"coreDatabase,omitempty"`
	Key     []byte `json:"key"`
}

const settingsName = "portal-store.json"

func (s settings) fingerprint() []byte {
	data, _ := json.Marshal(s)
	sum := sha256.Sum256(data)
	return sum[:]
}

func load(directory string) (settings, error) {
	var s settings
	path := filepath.Join(directory, settingsName)
	info, err := os.Lstat(path)
	if directory == "" || err != nil || !info.Mode().IsRegular() {
		return s, errors.New("a dedicated BFF directory with portal-store.json is required")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return s, errors.New("restrict portal-store.json to its owner")
	}
	if _, err := os.Lstat(filepath.Join(directory, "memberid.json")); !errors.Is(err, os.ErrNotExist) {
		return s, errors.New("keep the core installation separate from the BFF")
	}
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &s) != nil || len(s.Key) != 32 || s.Runtime == "" {
		return settings{}, errors.New("invalid BFF storage settings")
	}
	return s, nil
}

func ValidateDirectory(directory string) error {
	_, err := load(directory)
	return err
}

type Store struct {
	pool *pgxpool.Pool
	seal cipher.AEAD
}

func (s *Store) Close() { s.pool.Close() }

// Open only checks an existing installation. It never grants permissions,
// runs migrations, replaces a key or reconciles uncertain rotations.
func Open(ctx context.Context, dsn, directory string) (*Store, error) {
	cfg, err := load(directory)
	if err != nil {
		return nil, err
	}
	pool, err := connect(ctx, dsn)
	if err != nil {
		return nil, err
	}
	err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := checkIsolation(ctx, tx, cfg, true); err != nil {
			return err
		}
		version, err := history(ctx, tx, cfg)
		if err != nil {
			return err
		}
		if version != SchemaVersion() {
			return errors.New("upgrade the BFF database with memberid-operator")
		}
		return checkGrants(ctx, tx, cfg.Runtime)
	})
	if err != nil {
		pool.Close()
		return nil, err
	}
	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		pool.Close()
		return nil, err
	}
	seal, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool, seal: seal}, nil
}

func connect(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	if dsn == "" {
		return nil, errors.New("BFF database connection is required")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid BFF database settings")
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog"
	// A crash after claiming a token must not make it available again.
	config.ConnConfig.RuntimeParams["synchronous_commit"] = "on"
	return pgxpool.NewWithConfig(ctx, config)
}

// Check effective CONNECT, including PUBLIC and inherited grants. Only
// the two dedicated logins may access this database, apart from the DBA.
func checkIsolation(ctx context.Context, tx pgx.Tx, cfg settings, runtime bool) error {
	var isolated bool
	err := tx.QueryRow(ctx, `SELECT current_user=session_user
 AND current_user=CASE WHEN $2 THEN r.rolname ELSE o.rolname END
 AND r.oid<>o.oid AND r.rolcanlogin AND o.rolcanlogin
 AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls
       OR o.rolsuper OR o.rolcreaterole OR o.rolcreatedb OR o.rolreplication OR o.rolbypassrls)
 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member IN (r.oid,o.oid) OR roleid IN (r.oid,o.oid))
 AND NOT EXISTS (SELECT FROM aclexplode(coalesce(d.datacl,acldefault('d',o.oid)))
                 WHERE grantee NOT IN (r.oid,o.oid) OR (grantee=r.oid AND is_grantable))
 AND has_database_privilege(r.oid,d.oid,'CONNECT')
 AND NOT has_database_privilege(r.oid,d.oid,'CREATE,TEMPORARY')
 AND NOT has_schema_privilege(r.oid,'public','CREATE')
 AND ($3::text='' OR EXISTS (SELECT FROM pg_database c WHERE c.datname=$3 AND c.oid<>d.oid
       AND NOT has_database_privilege(r.oid,c.oid,'CONNECT')
       AND NOT has_database_privilege(o.oid,c.oid,'CONNECT')))
 FROM pg_database d JOIN pg_roles o ON o.oid=d.datdba JOIN pg_roles r ON r.rolname::text=$1
 WHERE d.datname=current_database()`, cfg.Runtime, runtime, cfg.Core).Scan(&isolated)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !isolated {
		return errors.New("check BFF owner, runtime role and database isolation including PUBLIC grants")
	}
	return nil
}

func grant(ctx context.Context, tx pgx.Tx, role string) error {
	name := pgx.Identifier{role}.Sanitize()
	_, err := tx.Exec(ctx, `GRANT USAGE ON SCHEMA admin_portal TO `+name+`;
 GRANT SELECT ON admin_portal.schema_history TO `+name+`;
 GRANT SELECT, INSERT, DELETE ON admin_portal.logins, admin_portal.sessions, admin_portal.revocations, admin_portal.logout_receipts TO `+name+`;
 GRANT UPDATE (sealed,expires_at,absolute_expires_at,generation,rotation_id,rotating_since,browser_hash,active) ON admin_portal.sessions TO `+name)
	if err != nil {
		return err
	}
	return checkGrants(ctx, tx, role)
}

func checkGrants(ctx context.Context, tx pgx.Tx, role string) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT has_schema_privilege($1::name,'admin_portal','USAGE')
 AND NOT has_schema_privilege($1::name,'admin_portal','CREATE')
 AND NOT has_any_column_privilege($1::name,'admin_portal.schema_history','INSERT,UPDATE')
 AND NOT has_table_privilege($1::name,'admin_portal.schema_history','DELETE,TRUNCATE')
 AND NOT has_any_column_privilege($1::name,'admin_portal.logins','UPDATE')
 AND NOT has_any_column_privilege($1::name,'admin_portal.revocations','UPDATE')
 AND NOT has_any_column_privilege($1::name,'admin_portal.logout_receipts','UPDATE')
 AND NOT EXISTS (SELECT FROM unnest(ARRAY['secret_hash','grant_hash','authenticated_at','logout_hash']) c
   WHERE has_column_privilege($1::name,'admin_portal.sessions',c,'UPDATE'))
 AND NOT EXISTS (SELECT FROM unnest(ARRAY['admin_portal.logins','admin_portal.sessions','admin_portal.revocations','admin_portal.logout_receipts']) t
   WHERE NOT has_table_privilege($1::name,t,'SELECT') OR NOT has_table_privilege($1::name,t,'INSERT')
      OR NOT has_table_privilege($1::name,t,'DELETE') OR has_table_privilege($1::name,t,'TRUNCATE'))
 AND NOT EXISTS (SELECT FROM unnest(ARRAY['sealed','expires_at','absolute_expires_at','generation','rotation_id','rotating_since','browser_hash','active']) c
   WHERE NOT has_column_privilege($1::name,'admin_portal.sessions',c,'UPDATE'))`, role).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("incorrect BFF runtime grants")
	}
	return nil
}

func history(ctx context.Context, tx pgx.Tx, cfg settings) (int, error) {
	rows, err := tx.Query(ctx, "SELECT version,sql_sha256,settings_sha256 FROM admin_portal.schema_history ORDER BY version")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var version int
		var checksum, key []byte
		if err := rows.Scan(&version, &checksum, &key); err != nil {
			return 0, err
		}
		if version != n+1 || version > SchemaVersion() {
			return 0, errors.New("unsupported BFF schema history")
		}
		expected := sha256.Sum256([]byte(steps[n]))
		if !bytes.Equal(checksum, expected[:]) || !bytes.Equal(key, cfg.fingerprint()) {
			return 0, fmt.Errorf("BFF schema %d checksum or storage settings mismatch", version)
		}
		n++
	}
	if rows.Err() != nil {
		return 0, rows.Err()
	}
	if n == 0 {
		return 0, errors.New("missing BFF schema version")
	}
	return n, nil
}

type Receipt struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

type Result struct {
	Version  int      `json:"schemaVersion"`
	Upgraded bool     `json:"upgraded"`
	Backup   *Receipt `json:"backup,omitempty"`
}

type Backup func(snapshot string, version int) (Receipt, error)

func maintenance(ctx context.Context, dsn string, cfg settings, f func(pgx.Tx) error) error {
	pool, err := connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := checkIsolation(ctx, tx, cfg, false); err != nil {
			return err
		}
		var quiet bool
		err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(5066049,1) AND NOT EXISTS
    (SELECT FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid())`).Scan(&quiet)
		if err != nil {
			return err
		}
		if !quiet {
			return errors.New("stop all BFF database clients before maintenance")
		}
		return f(tx)
	})
}

func empty(ctx context.Context, tx pgx.Tx) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM pg_namespace
 WHERE nspname NOT IN ('public','information_schema') AND nspname !~ '^pg_')
 AND NOT EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)`).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("a new empty BFF database is required")
	}
	return nil
}

func Initialize(ctx context.Context, dsn, directory, role, core string) error {
	if role == "" || directory == "" {
		return errors.New("provide a new BFF directory and a runtime role")
	}
	cfg := settings{Runtime: role, Core: core, Key: make([]byte, 32)}
	if _, err := rand.Read(cfg.Key); err != nil {
		return err
	}
	return maintenance(ctx, dsn, cfg, func(tx pgx.Tx) error {
		if err := empty(ctx, tx); err != nil {
			return err
		}
		if err := migrate(ctx, tx, cfg, 0, nil); err != nil {
			return err
		}
		data, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		if err = os.Mkdir(directory, 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(directory, settingsName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(append(data, '\n'))
		return errors.Join(err, f.Sync(), f.Close())
	})
}

// Maintain takes a standalone backup or upgrades under the same writer
// exclusion. A current-version upgrade does not write or take a backup.
func Maintain(ctx context.Context, dsn, directory string, upgrade bool, backup Backup) (Result, error) {
	cfg, err := load(directory)
	if err != nil {
		return Result{}, err
	}
	var result Result
	err = maintenance(ctx, dsn, cfg, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE admin_portal.schema_history,admin_portal.logins,admin_portal.sessions,admin_portal.revocations,admin_portal.logout_receipts IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
			return err
		}
		version, err := history(ctx, tx, cfg)
		if err != nil {
			return err
		}
		result.Version = version
		if !upgrade && version != SchemaVersion() {
			return errors.New("back up with the installed BFF version")
		}
		if upgrade && version == SchemaVersion() {
			return nil
		}
		var snapshot string
		if err = tx.QueryRow(ctx, "SELECT pg_export_snapshot()").Scan(&snapshot); err != nil {
			return err
		}
		receipt, err := backup(snapshot, version)
		if err != nil {
			return err
		}
		if receipt.ID == "" || len(receipt.SHA256) != 64 {
			return errors.New("missing BFF backup receipt")
		}
		result.Backup = &receipt
		if !upgrade {
			return nil
		}
		if err := migrate(ctx, tx, cfg, version, &receipt); err != nil {
			return err
		}
		result.Upgraded = true
		result.Version = SchemaVersion()
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

func migrate(ctx context.Context, tx pgx.Tx, cfg settings, from int, receipt *Receipt) error {
	var id, digest *string
	if receipt != nil {
		id = &receipt.ID
		digest = &receipt.SHA256
	}
	for i := from; i < SchemaVersion(); i++ {
		if _, err := tx.Exec(ctx, steps[i]); err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(steps[i]))
		if _, err := tx.Exec(ctx, `INSERT INTO admin_portal.schema_history
   (version,sql_sha256,settings_sha256,backup_id,backup_sha256) VALUES ($1,$2,$3,$4,$5)`, i+1, sum[:], cfg.fingerprint(), id, digest); err != nil {
			return err
		}
	}
	return grant(ctx, tx, cfg.Runtime)
}

// Recover runs a verified restore into an empty database. Only the matching
// executable may reapply runtime grants, after checking the restored history.
func Recover(ctx context.Context, dsn, directory string, restore func() error) error {
	cfg, err := load(directory)
	if err != nil {
		return err
	}
	return maintenance(ctx, dsn, cfg, func(tx pgx.Tx) error {
		if err := empty(ctx, tx); err != nil {
			return err
		}
		if err := restore(); err != nil {
			return err
		}
		version, err := history(ctx, tx, cfg)
		if err != nil {
			return err
		}
		if version != SchemaVersion() {
			return errors.New("recover with the original BFF executable")
		}
		var volatile bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM admin_portal.sessions) OR EXISTS(SELECT FROM admin_portal.logins)`).Scan(&volatile); err != nil {
			return err
		}
		if volatile {
			return errors.New("a BFF recovery set must exclude login and session data")
		}
		return grant(ctx, tx, cfg.Runtime)
	})
}
