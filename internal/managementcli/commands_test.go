package managementcli

import (
	"encoding/json"
	"io"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestRemoteOrganizationCreate(t *testing.T) {
	method, route, body, err := operation([]string{"organization", "create", "--name", "Example"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(body)
	if err != nil || method != "POST" || route != "/api/organizations" || string(data) != `{"displayName":"Example"}` {
		t.Fatal(method, route, string(data), err)
	}
}

func TestRemoteMemberRouteUsesArgumentRoles(t *testing.T) {
	org := identity.ResourceUUID{0: 0xf1, 6: 0x44, 8: 0x80}.Encode(identity.OrganizationKind)
	member := identity.ResourceUUID{0: 0x12, 6: 0x40, 8: 0x90}.Encode(identity.MemberKind)
	for _, command := range [][]string{{"member", "block"}, {"administrator", "grant"}, {"administrator", "revoke"}} {
		run := func(o, m string) (string, error) {
			args := append(command, "--member", m, "--organization", o)
			_, route, _, err := operation(args, io.Discard)
			return route, err
		}
		want := "/api/organizations/" + org + "/members/" + member
		if command[0] == "administrator" {
			want += "/administrator"
		}
		if route, err := run(org, member); err != nil || route != want {
			t.Fatal(command, route, err)
		}
		for _, pair := range [][2]string{{"org_" + member, member}, {org, "mbr_" + org}, {org, "38e876d3-bdaa-7dc0-9ee9-69cc542b98dc"}} {
			if route, err := run(pair[0], pair[1]); err == nil || route != "" {
				t.Fatal("accepted obsolete spelling", command, route)
			}
		}
	}
}
