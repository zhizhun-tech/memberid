//go:build integration

package operatorcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestDatabaseCheckPreservesUninitializedDatabases(t *testing.T) {
	for _, foreignTable := range []bool{false, true} {
		t.Run(map[bool]string{false: "empty", true: "unrelated data"}[foreignTable], func(t *testing.T) {
			database := testdb.Create(t)
			t.Setenv("MEMBERID_DATABASE_URL", database)
			connection, err := pgx.Connect(t.Context(), database)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close(t.Context())
			if foreignTable {
				if _, err := connection.Exec(t.Context(), "CREATE TABLE retained_example(value text); INSERT INTO retained_example VALUES ('preserve');"); err != nil {
					t.Fatal(err)
				}
			}
			var output, diagnostic bytes.Buffer
			if err := run(t.Context(), []string{"database", "check"}, &output, &diagnostic); !errors.Is(err, identity.ErrSchemaRequired) {
				t.Fatalf("uninitialized check: %v", err)
			}
			if output.Len() != 0 || diagnostic.Len() != 0 {
				t.Fatal("unsuccessful check emitted a success result or diagnostics")
			}
			var count int
			if err := connection.QueryRow(t.Context(), "SELECT count(*) FROM pg_tables WHERE schemaname='public'").Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != map[bool]int{false: 0, true: 1}[foreignTable] {
				t.Fatal("check changed the database schema")
			}
			if foreignTable {
				var value string
				if err := connection.QueryRow(t.Context(), "SELECT value FROM retained_example").Scan(&value); err != nil || value != "preserve" {
					t.Fatal("check changed existing data", err)
				}
			}
		})
	}
}

func TestDatabaseCheckUsesReadOnlyStartupValidation(t *testing.T) {
	database := testdb.Create(t)
	if err := identity.Initialize(t.Context(), database); err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.Connect(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(t.Context())
	address, err := url.Parse(database)
	if err != nil {
		t.Fatal(err)
	}
	query := address.Query()
	query.Set("default_transaction_read_only", "on")
	address.RawQuery = query.Encode()
	t.Setenv("MEMBERID_DATABASE_URL", address.String())
	t.Setenv("MEMBERID_PHONE_ENABLED", "invalid-provider-setting")
	t.Setenv("MEMBERID_DINGTALK_ENABLED", "invalid-provider-setting")
	var output, diagnostic bytes.Buffer
	if err := run(t.Context(), []string{"database", "check"}, &output, &diagnostic); err != nil {
		t.Fatal("read-only database check failed", err)
	}
	var result map[string]bool
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || len(result) != 1 || !result["compatible"] || diagnostic.Len() != 0 {
		t.Fatal("unexpected compatibility result", err)
	}
	if _, err := connection.Exec(t.Context(), "ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check; UPDATE memberid_schema SET version=version-1"); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := run(t.Context(), []string{"database", "check"}, &output, &diagnostic); !errors.Is(err, identity.ErrSchemaRequired) || output.Len() != 0 {
		t.Fatal("incompatible schema check did not fail without success output", err)
	}
	var version int
	if err := connection.QueryRow(t.Context(), "SELECT version FROM memberid_schema").Scan(&version); err != nil || version != identity.SchemaVersion-1 {
		t.Fatal("incompatible schema was changed", err)
	}
}

func TestDatabaseIDMigrationPlan(t *testing.T) {
	ctx := t.Context()
	database := identity.Schema52Fixture(t).Database().Config().ConnString()
	t.Setenv("MEMBERID_DATABASE_URL", database)
	args := []string{"database", "id-migration-plan"}
	var output, diagnostic bytes.Buffer
	var plan identity.IDMigrationPlan
	if err := run(ctx, args, &output, &diagnostic); err != nil || json.Unmarshal(output.Bytes(), &plan) != nil ||
		plan.SchemaVersion != 52 || len(plan.Mappings) == 0 || plan.Review["consoleConfigurationUnchecked"] != 1 || len(plan.Blockers) != 0 {
		t.Fatal("database-only inventory", err)
	}
	if bytes.Contains(output.Bytes(), []byte("uuidVersion")) || bytes.Contains(output.Bytes(), []byte("encoding")) {
		t.Fatal("unexpected change to default report")
	}
	output.Reset()
	plan = identity.IDMigrationPlan{}
	if err := run(ctx, append(args, "--extended"), &output, &diagnostic); err != nil || json.Unmarshal(output.Bytes(), &plan) != nil ||
		len(plan.Mappings) == 0 || plan.Mappings[0].IDMigrationSource == nil || plan.Mappings[0].Action != "rekey" {
		t.Fatal("extended inventory", err)
	}
	dir := t.TempDir()
	args = append(args, "--directory", dir)
	output.Reset()
	if err := run(ctx, args, &output, &diagnostic); err == nil || output.Len() != 0 {
		t.Fatal("missing console configuration produced a report")
	}
	data := []byte(`{"origin":"https://admin.example.test","clientId":"invalid-private-value","clientSecretFile":"absent"}`)
	if err := os.WriteFile(filepath.Join(dir, "console.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]string{args, append(args, "--extended")} {
		output.Reset()
		plan = identity.IDMigrationPlan{}
		if err := run(ctx, input, &output, &diagnostic); err == nil || json.Unmarshal(output.Bytes(), &plan) != nil ||
			plan.Blockers["consoleClientMismatch"] != 1 || strings.Contains(output.String(), "invalid-private-value") {
			t.Fatal("expected a redacted blocker report and a failing exit status")
		}
	}
}

func TestDatabaseIDMigrationPlanRejectsInvalidFlags(t *testing.T) {
	t.Setenv("MEMBERID_DATABASE_URL", "invalid-database-url")
	for _, flags := range [][]string{{"--extended", "--extended"}, {"--extended", "--directory"}, {"--directory", "dir", "--directory", "dir"}, {"--other"}} {
		var output, diagnostic bytes.Buffer
		args := append([]string{"database", "id-migration-plan"}, flags...)
		if err := run(t.Context(), args, &output, &diagnostic); err == nil || !strings.Contains(err.Error(), "usage: memberid-operator database id-migration-plan") || output.Len() != 0 {
			t.Fatal("invalid flags did not produce usage", flags, err)
		}
	}
}

func TestDatabaseCheckRejectsArgumentsBeforeConnecting(t *testing.T) {
	t.Setenv("MEMBERID_DATABASE_URL", "invalid-database-url")
	for _, args := range [][]string{{"database", "check", "extra"}, {"database", "check", "--directory", "unused"}, {"database", "unknown"}} {
		var output, diagnostic bytes.Buffer
		want := "usage: memberid-operator database"
		if args[1] == "unknown" {
			want = `unknown command "unknown" for "memberid-operator database"`
		}
		if err := run(t.Context(), args, &output, &diagnostic); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatal("unsupported database arguments were not rejected", err)
		}
		if output.Len() != 0 || diagnostic.Len() != 0 {
			t.Fatal("invalid arguments emitted unexpected output")
		}
	}
}
