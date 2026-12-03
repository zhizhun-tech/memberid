//go:build integration

package recovery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestBackupCheckIndependentOfMigrationTarget(t *testing.T) {
	dir, manifest := syntheticRecoverySet(t)
	manifest.SchemaVersion = 42
	writeJSON := func(path string, value any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeJSON(filepath.Join(dir, "manifest.json"), manifest)
	_, receipt, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Compile the same operator command with just the migration target lowered
	// below the backup's version. The checkout and the recovery set stay intact.
	source, err := filepath.Abs(filepath.Join("..", "identity", "database_upgrade.go"))
	if err != nil {
		t.Fatal(err)
	}
	code, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	declaration := []byte(fmt.Sprintf("const SchemaVersion = %d\n", identity.SchemaVersion))
	code = bytes.ReplaceAll(code, []byte("\r\n"), []byte("\n"))
	if bytes.Count(code, declaration) != 1 {
		t.Fatal("cannot isolate the migration target")
	}
	tmp := t.TempDir()
	modified := filepath.Join(tmp, "database_upgrade.go")
	if err := os.WriteFile(modified, bytes.Replace(code, declaration, []byte("const SchemaVersion = 41\n"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(tmp, "overlay.json")
	writeJSON(overlay, map[string]any{"Replace": map[string]string{source: modified}})
	command := exec.CommandContext(t.Context(), "go", "run", "-overlay", overlay, "../../cmd/memberid", "database", "backup-check", "--backup-directory", dir)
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
