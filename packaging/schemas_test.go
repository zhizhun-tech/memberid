package packaging

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
)

func TestReleaseSchemas(t *testing.T) {
	raw, err := os.ReadFile("components.json")
	if err != nil {
		t.Fatal(err)
	}
	var release struct {
		Core int `json:"schemaVersion"`
		BFF  int `json:"bffSchemaVersion"`
	}
	if err := json.Unmarshal(raw, &release); err != nil {
		t.Fatal(err)
	}
	if release.Core != identity.SchemaVersion || release.BFF != portalstore.SchemaVersion() {
		t.Fatalf("update the distribution manifest for core %d and BFF %d", identity.SchemaVersion, portalstore.SchemaVersion())
	}
}
