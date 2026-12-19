package recovery

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/pgtools"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
)

func portal(release string) backupProfile {
	return backupProfile{
		component: "admin-portal-bff", release: release,
		supports: func(v int) bool { return release != "" && v >= 1 && v <= portalstore.SchemaVersion() },
		validate: func(dir string, _ int) error { return portalstore.ValidateDirectory(dir) },
		// A snapshot cannot prove whether credentials were consumed, revoked or
		// replaced afterwards. Never restore a browser session or pending login.
		dumpOptions: []string{"--schema=admin_portal", "--exclude-table-data=admin_portal.sessions", "--exclude-table-data=admin_portal.logins"},
	}
}

func CreatePortal(ctx context.Context, dsn, directory, destination, release, snapshot string, schema int) (portalstore.Receipt, error) {
	receipt, err := portal(release).create(ctx, dsn, directory, destination, "pg_dump", snapshot, schema)
	return portalstore.Receipt{ID: receipt.ID, SHA256: receipt.SHA256}, err
}

func VerifyPortal(directory, release string) (portalstore.Result, error) {
	manifest, receipt, err := portal(release).verify(directory)
	if err != nil {
		return portalstore.Result{}, err
	}
	if manifest.SchemaVersion != portalstore.SchemaVersion() {
		return portalstore.Result{}, errors.New("use the original Admin Portal BFF version for recovery")
	}
	return portalstore.Result{Version: manifest.SchemaVersion, Backup: &portalstore.Receipt{ID: receipt.ID, SHA256: receipt.SHA256}}, nil
}

func RestorePortal(ctx context.Context, dsn, source, directory, release string) (portalstore.Result, error) {
	result, err := VerifyPortal(source, release)
	if err != nil {
		return portalstore.Result{}, err
	}
	target, err := outside(source, directory)
	if err != nil {
		return portalstore.Result{}, err
	}
	version, err := exec.CommandContext(ctx, "pg_restore", "--version").Output()
	if err != nil || !strings.HasPrefix(string(version), "pg_restore (PostgreSQL) 18.") {
		return portalstore.Result{}, errors.New("PostgreSQL 18 pg_restore is required")
	}
	env, cleanup, err := pgtools.DumpEnvironment(dsn)
	if err != nil {
		return portalstore.Result{}, err
	}
	defer cleanup()
	err = portalstore.Recover(ctx, dsn, filepath.Join(source, "installation"), func() error {
		if err := copyInstallation(filepath.Join(source, "installation"), target); err != nil {
			return err
		}
		cmd := exec.CommandContext(ctx, "pg_restore", "--dbname=service=memberid-backup", "--no-owner", "--no-acl", "--no-password", "--single-transaction", "--", filepath.Join(source, "database.dump"))
		cmd.Env = env
		var diagnostics diagnosticCount
		cmd.Stderr = &diagnostics
		if err := cmd.Run(); err != nil || diagnostics != 0 {
			return errors.New("BFF restore failed or reported warnings, keep the target offline and retry with new destinations")
		}
		return nil
	})
	return result, err
}
