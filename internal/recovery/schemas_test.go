package recovery

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestStandaloneCleanupUsesVerifiedSchemas(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "docs", "recovery-sessions.sql"))
	if err != nil {
		t.Fatal(err)
	}
	last := 0
	for _, field := range supportedSchemas {
		version, err := strconv.Atoi(field)
		if err != nil || version <= last || !supportsSchema(version) {
			t.Fatalf("invalid or out-of-order recovery schema %q", field)
		}
		last = version
	}
	guard := "(SELECT version FROM memberid_schema) NOT IN (" + strings.Join(supportedSchemas, ", ") + ") THEN"
	if last == 0 || !strings.Contains(string(script), guard) {
		t.Fatal("regenerate the offline schema guard with python3 scripts/update_recovery_sql.py")
	}
}
