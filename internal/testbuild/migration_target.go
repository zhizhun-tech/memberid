//go:build integration

// Package testbuild prepares alternate builds for integration tests.
package testbuild

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// MigrationTargetOverlay changes only the migration target in a temporary Go build.
func MigrationTargetOverlay(t *testing.T, target int) string {
	t.Helper()
	source, err := filepath.Abs(filepath.Join("..", "..", "internal", "identity", "database_upgrade.go"))
	if err != nil {
		t.Fatal(err)
	}
	code, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	declaration := func(version int) []byte {
		return []byte(fmt.Sprintf("const SchemaVersion = %d\n", version))
	}
	code = bytes.ReplaceAll(code, []byte("\r\n"), []byte("\n"))
	if bytes.Count(code, declaration(identity.SchemaVersion)) != 1 {
		t.Fatal("cannot isolate the migration target")
	}
	tmp := t.TempDir()
	modified := filepath.Join(tmp, "database_upgrade.go")
	if err := os.WriteFile(modified, bytes.Replace(code, declaration(identity.SchemaVersion), declaration(target), 1), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"Replace": map[string]string{source: modified}})
	if err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(tmp, "overlay.json")
	if err := os.WriteFile(overlay, data, 0600); err != nil {
		t.Fatal(err)
	}
	return overlay
}
