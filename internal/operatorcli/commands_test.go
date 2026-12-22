package operatorcli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

func run(ctx context.Context, args []string, out, stderr io.Writer) error {
	return Run(ctx, args, out, stderr, "dev")
}

func TestSAMLDisclosureCommands(t *testing.T) {
	for _, name := range []string{"inspect-use", "configure-use"} {
		var usage bytes.Buffer
		err := run(t.Context(), []string{"saml", "sp", name, "--help"}, io.Discard, &usage)
		if err != nil || !strings.Contains(usage.String(), "-organization") {
			t.Errorf("missing saml sp %s command or organization selector: %v", name, err)
		}
	}
}

func TestInstallationCommands(t *testing.T) {
	var out bytes.Buffer
	if err := Run(t.Context(), []string{"version"}, &out, io.Discard, "test-version"); err != nil || out.String() != "MemberID test-version\n" {
		t.Fatal(out.String(), err)
	}
	for _, args := range [][]string{nil, {"client"}, {"client", "unexpected"}, {"remote", "login"}, {"serve"}, {"serve-management"}, {"serve-console"}} {
		out.Reset()
		if err := run(t.Context(), args, &out, io.Discard); err == nil || out.Len() != 0 {
			t.Errorf("unexpected result for %q: %v %q", args, err, out.String())
		}
	}
	for cmd, operation := range map[string]string{
		"database": "backup-check", "config": "export-jwks", "client": "rotate-secret",
		"administrator": "status", "setup": "reset-password", "grant": "revoke",
		"saml nameid": "provision", "member email": "inspect", "dingtalk": "allow-system-member",
		"database id-migration-plan": "verify-export",
	} {
		out.Reset()
		err := run(t.Context(), append(strings.Fields(cmd), "--help"), &out, io.Discard)
		if err != nil || !strings.Contains(out.String(), operation) {
			t.Errorf("missing help for %s %s: %v", cmd, operation, err)
		}
	}
}
