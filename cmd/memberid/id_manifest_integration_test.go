//go:build integration

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestDatabaseIDManifest(t *testing.T) {
	ctx := t.Context()
	database := testdb.Create(t)
	if err := identity.Initialize(ctx, database); err != nil {
		t.Fatal(err)
	}
	writer, err := pgx.Connect(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close(ctx)
	address, err := url.Parse(database)
	if err != nil {
		t.Fatal(err)
	}
	q := address.Query()
	q.Set("default_transaction_read_only", "on")
	address.RawQuery = q.Encode()
	t.Setenv("MEMBERID_DATABASE_URL", address.String())
	parent := t.TempDir()
	directory := filepath.Join(parent, "installation")
	if err := config.Initialize(directory, "https://issuer.example.test", false, false); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(parent, "plan.json")
	next := filepath.Join(parent, "next.json")
	report := filepath.Join(parent, "drift.json")
	call := func(success bool, action string, flags ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		args := []string{"database", "id-migration-plan", action, "--directory", directory}
		err := run(ctx, append(args, flags...), &out, &diag)
		if (err == nil) != success || strings.Contains(out.String(), "org_") || strings.Contains(out.String(), "mbr_") || diag.Len() != 0 {
			t.Fatal(action, err, "unexpected exit status or sensitive output")
		}
		return out.String()
	}
	read := func(path string) []byte {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Fatal("unprotected or missing file", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	call(false, "create", "--manifest", file)
	call(false, "verify", "--manifest", file, "--output-file", next)
	call(false, "reconcile", "--output-file", file)
	call(false, "create", "--output-file", file, "--output-file", next)
	summary := call(true, "create", "--output-file", file)
	data := read(file)
	sum := sha256.Sum256(data)
	if !strings.Contains(summary, hex.EncodeToString(sum[:])) || !strings.Contains(call(true, "verify", "--manifest", file), hex.EncodeToString(sum[:])) {
		t.Fatal("wrong file digest")
	}
	call(false, "create", "--output-file", file)
	if _, err := writer.Exec(ctx, "INSERT INTO organizations(id,name) VALUES(uuidv7(),'new organization')"); err != nil {
		t.Fatal(err)
	}
	stale := call(false, "verify", "--manifest", file, "--report-file", report)
	var changes identity.IDManifestChanges
	if !strings.Contains(stale, `"added":1`) || strings.Contains(stale, "manifestSha256") || json.Unmarshal(read(report), &changes) != nil || len(changes.Added) != 1 || changes.Added[0].Kind != "organization" {
		t.Fatal("missing drift report")
	}
	call(true, "reconcile", "--manifest", file, "--output-file", next)
	call(true, "verify", "--manifest", next)
	if !bytes.Equal(data, read(file)) {
		t.Fatal("original overwritten")
	}
	if err := os.WriteFile(next, bytes.Replace(read(next), []byte("targetUuid"), []byte("changedUuid"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	if call(false, "verify", "--manifest", next) != "" {
		t.Fatal("reported unauthenticated data")
	}
	if _, err := writer.Exec(ctx, "ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check; UPDATE memberid_schema SET version=51"); err != nil {
		t.Fatal(err)
	}
	older := filepath.Join(parent, "older.json")
	call(false, "create", "--output-file", older)
	if _, err := os.Stat(older); !os.IsNotExist(err) {
		t.Fatal("wrote plan for unsupported source")
	}
}
