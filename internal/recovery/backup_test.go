package recovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func syntheticRecoverySet(t *testing.T) (string, Manifest) {
	t.Helper()
	dir := t.TempDir()
	if err := config.Initialize(filepath.Join(dir, "installation"), "https://auth.example.test", false, false); err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(dir, "database.dump")
	if err := os.WriteFile(dump, []byte("synthetic archive bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	files, err := inventory(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{Version: 1, ID: "synthetic-recovery", SchemaVersion: identity.SchemaVersion, CreatedAt: time.Now().UTC(), Files: files}
	return dir, manifest
}

func TestRecoveryRejectsUnusableConsoleCAWithMatchingChecksums(t *testing.T) {
	dir, manifest := syntheticRecoverySet(t)
	installation := filepath.Join(dir, "installation")
	if err := config.WriteExclusive(filepath.Join(installation, "console.json"), []byte(`{"issuerCaFile":"issuer-ca.pem"}`)); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteExclusive(filepath.Join(installation, "issuer-ca.pem"), []byte("broken")); err != nil {
		t.Fatal(err)
	}
	files, err := inventory(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Files = files
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.WriteExclusive(filepath.Join(dir, "manifest.json"), data); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "issuer-ca.pem") {
		t.Fatal("expected the recovery set's CA to be checked", err)
	}
}

func TestRecoveryRejectsChangedMissingAndExtraFiles(t *testing.T) {
	dir, manifest := syntheticRecoverySet(t)
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.WriteExclusive(filepath.Join(dir, "manifest.json"), data); err != nil {
		t.Fatal(err)
	}
	if _, receipt, err := Verify(dir); err != nil || receipt.ID != manifest.ID || len(receipt.SHA256) != 64 {
		t.Fatal(receipt, err)
	}
	for _, change := range []string{"modified dump", "missing dump", "extra file", "changed key"} {
		t.Run(change, func(t *testing.T) {
			var path string
			var original []byte
			switch change {
			case "modified dump", "missing dump":
				path = filepath.Join(dir, "database.dump")
			case "extra file":
				path = filepath.Join(dir, "unexpected")
			case "changed key":
				path = filepath.Join(dir, "installation", "signing-key.pem")
			}
			if change != "extra file" {
				original, err = os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
			}
			if change == "missing dump" {
				err = os.Remove(path)
			} else {
				err = os.WriteFile(path, []byte("changed"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := Verify(dir); err == nil {
				t.Fatal("accepted mismatched recovery set")
			}
			if change == "extra file" {
				err = os.Remove(path)
			} else {
				err = os.WriteFile(path, original, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The known source versions in these fixtures are independent of the build's
// migration target. Every case uses the same archived files and checksums.
func TestRecoveryManifestSchemaPolicy(t *testing.T) {
	dir, manifest := syntheticRecoverySet(t)
	last, err := strconv.Atoi(supportedSchemas[len(supportedSchemas)-1])
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{42, 43, 25, last + 1} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			manifest.SchemaVersion = version
			data, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			_, receipt, err := Verify(dir)
			if version == 42 || version == 43 {
				if err != nil || receipt.ID != manifest.ID {
					t.Fatalf("verified backup rejected: %v", err)
				}
			} else if err == nil || err.Error() != "unsupported recovery manifest" {
				t.Fatalf("expected unsupported recovery manifest, got %v", err)
			}
		})
	}
}
