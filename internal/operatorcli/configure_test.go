package operatorcli

import (
	"context"
	"io"
	"testing"
)

func TestRetiredManagementRotationCommand(t *testing.T) {
	if err := run(context.Background(), []string{"config", "rotate-management-secret", "--directory", t.TempDir()}, io.Discard, io.Discard); err == nil {
		t.Fatal("retired credential rotation accepted")
	}
}
