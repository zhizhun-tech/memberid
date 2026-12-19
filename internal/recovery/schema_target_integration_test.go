//go:build integration

package recovery

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testbuild"
)

func TestBackupCheckIndependentOfMigrationTarget(t *testing.T) {
	dir, manifest := syntheticRecoverySet(t)
	manifest.SchemaVersion = 42
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	_, receipt, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Compile the same operator command with just the migration target lowered
	// below the backup's version. The checkout and the recovery set stay intact.
	overlay := testbuild.MigrationTargetOverlay(t, 41)
	command := exec.CommandContext(t.Context(), "go", "run", "-overlay", overlay, "../../cmd/memberid-operator", "database", "backup-check", "--backup-directory", dir)
	command.Stderr = os.Stderr
	output, err := command.Output()
	if err != nil {
		t.Fatalf("backup-check with a lower migration target: %v", err)
	}
	var result struct {
		SchemaVersion int `json:"schemaVersion"`
		identity.UpgradeBackup
	}
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != manifest.SchemaVersion || result.UpgradeBackup != receipt {
		t.Fatal("changing the migration target changed the verified recovery receipt")
	}
}
