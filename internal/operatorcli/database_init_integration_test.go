//go:build integration

package operatorcli

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testbuild"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestDatabaseInitRecordsInstalledVersion(t *testing.T) {
	for _, target := range []int{identity.SchemaVersion, identity.SchemaVersion + 1} {
		args := []string{"run"}
		if target != identity.SchemaVersion {
			args = append(args, "-overlay", testbuild.MigrationTargetOverlay(t, target))
		}
		for _, root := range []bool{false, true} {
			t.Run(fmt.Sprintf("target_%d/root_%t", target, root), func(t *testing.T) {
				dsn := testdb.Create(t)
				t.Setenv("MEMBERID_DATABASE_URL", dsn)
				command := append(args, "../../cmd/memberid-operator", "database", "init")
				if root {
					command = append(command, "--initial-root-password-file", filepath.Join(t.TempDir(), "password"))
				}
				if output, err := exec.CommandContext(t.Context(), "go", command...).CombinedOutput(); err != nil {
					t.Fatalf("database init: %v: %s", err, output)
				}
				db, err := pgx.Connect(t.Context(), dsn)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close(t.Context())
				var installed, recorded int
				var provisioned bool
				err = db.QueryRow(t.Context(), `SELECT (SELECT version FROM memberid_schema),
					(changes->>'schemaVersion')::int, (changes->>'rootProvisioned')::bool
					FROM management_events WHERE action='database.initialize'`).Scan(&installed, &recorded, &provisioned)
				if err != nil {
					t.Fatal(err)
				}
				if installed != identity.SchemaVersion || recorded != installed || provisioned != root {
					t.Fatalf("target=%d installed=%d recorded=%d rootProvisioned=%t", target, installed, recorded, provisioned)
				}
				t.Logf("target=%d installed=%d recorded=%d rootProvisioned=%t", target, installed, recorded, provisioned)
			})
		}
	}
}
