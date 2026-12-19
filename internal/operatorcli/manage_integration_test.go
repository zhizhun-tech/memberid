//go:build integration

package operatorcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestOperatorCommands(t *testing.T) {
	t.Setenv("MEMBERID_DATABASE_URL", testdb.Create(t))
	var output, diagnostic bytes.Buffer
	execute := func(args ...string) {
		t.Helper()
		output.Reset()
		diagnostic.Reset()
		if err := run(t.Context(), args, &output, &diagnostic); err != nil {
			t.Fatalf("command failed: %v", err)
		}
	}
	execute("database", "init")
	execute("organization", "create", "--name", "Example organization")
	var organization identity.Organization
	if err := json.Unmarshal(output.Bytes(), &organization); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"organization", "set-slug", "--organization", organization.ID, "--slug", "example"}, &output, &diagnostic); err == nil {
		t.Fatal("operator assigned a login slug")
	}
	execute("member", "create", "--organization", organization.ID, "--name", "Example member")
	var member identity.Member
	if err := json.Unmarshal(output.Bytes(), &member); err != nil {
		t.Fatal(err)
	}
	execute("member", "block", "--organization", organization.ID, "--member", member.ID)
	if err := json.Unmarshal(output.Bytes(), &member); err != nil || member.Status != "blocked" {
		t.Fatalf("block result: %+v, %v", member, err)
	}
	execute("member", "unblock", "--organization", organization.ID, "--member", member.ID)
	if err := json.Unmarshal(output.Bytes(), &member); err != nil || member.Status != "active" {
		t.Fatalf("unblock result: %+v, %v", member, err)
	}
	if err := run(t.Context(), []string{"database", "init"}, &output, &diagnostic); err != identity.ErrDatabaseNotEmpty {
		t.Fatalf("reinitialization did not refuse existing data: %v", err)
	}
}

func TestAdministratorRecoveryWithoutRoot(t *testing.T) {
	t.Setenv("MEMBERID_DATABASE_URL", testdb.Create(t))
	var output, diagnostic bytes.Buffer
	execute := func(args ...string) {
		t.Helper()
		output.Reset()
		if err := run(t.Context(), args, &output, &diagnostic); err != nil {
			t.Fatal(args[0], err)
		}
	}
	execute("database", "init")
	status := func(want int) string {
		t.Helper()
		execute("administrator", "status")
		var v struct {
			OrganizationID      string
			AdministratorStatus identity.AdministratorStatus
		}
		if err := json.Unmarshal(output.Bytes(), &v); err != nil || v.AdministratorStatus.Available != want || v.AdministratorStatus.Recovery != "installation_operator" || slices.Contains(v.AdministratorStatus.Warnings, "no_administrator") != (want == 0) || slices.Contains(v.AdministratorStatus.Warnings, "no_local_password") {
			t.Fatal("wrong recovery status", v, err)
		}
		return v.OrganizationID
	}
	org := status(0)
	create := func(username string) string {
		t.Helper()
		execute("member", "create", "--organization", org, "--name", "Administrator")
		var member identity.Member
		if err := json.Unmarshal(output.Bytes(), &member); err != nil {
			t.Fatal(err)
		}
		execute("member", "set-password", "--organization", org, "--member", member.ID, "--username", username)
		status(0)
		execute("administrator", "grant", "--organization", org, "--member", member.ID)
		status(1)
		return member.ID
	}
	first := create("first")
	args := []string{"member", "block", "--organization", org, "--member", first}
	var preview *identity.AdministratorImpact
	if err := run(t.Context(), args, &output, &diagnostic); !errors.As(err, &preview) || !preview.LosesLastAdministrator {
		t.Fatal("missing preview", err)
	}
	status(1)
	execute(append(args, "--confirm-impact", preview.Confirmation)...)
	status(0)
	create("replacement")
}

func TestExplicitPhoneBindingCommands(t *testing.T) {
	database := testdb.Create(t)
	t.Setenv("MEMBERID_DATABASE_URL", database)
	var output, diagnostic bytes.Buffer
	execute := func(args ...string) {
		t.Helper()
		output.Reset()
		if err := run(t.Context(), args, &output, &diagnostic); err != nil {
			t.Fatal(err)
		}
	}
	execute("database", "init")
	store, err := identity.Open(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	organization, err := store.CreateOrganization(t.Context(), identity.OperatorPrincipal(), "Example Team")
	if err != nil {
		t.Fatal(err)
	}
	member, err := store.CreateMember(t.Context(), identity.OperatorPrincipal(), organization.ID, "Example Member")
	if err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"factor", "inspect", "--phone", "19900000001"}, &output, &diagnostic); err != identity.ErrNotFound {
		t.Fatal("lookup created unverified evidence", err)
	}
	factor, err := store.EnsureFactor(t.Context(), "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	execute("factor", "inspect", "--phone", "19900000001")
	var found identity.Factor
	if err := json.Unmarshal(output.Bytes(), &found); err != nil || found.ID != factor.ID {
		t.Fatal("incorrect verified factor lookup", err)
	}
	execute("member", "bind-factor", "--organization", organization.ID, "--member", member.ID, "--factor", factor.ID)
	var binding identity.Binding
	if err := json.Unmarshal(output.Bytes(), &binding); err != nil || binding.MemberID != member.ID || binding.FactorID != factor.ID {
		t.Fatal("incorrect explicit binding", err)
	}
	if err := run(t.Context(), []string{"member", "bind-factor", "--organization", organization.ID, "--member", member.ID, "--phone", "19900000001"}, &output, &diagnostic); err == nil {
		t.Fatal("binding accepted a phone in place of verified factor evidence")
	}
}
