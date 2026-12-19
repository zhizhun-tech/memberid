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
	members := "/api/organizations/" + org + "/members"
	item := members + "/" + member
	for _, test := range []struct {
		command, action, method, path, body string
	}{
		{"member", "create", "POST", members, `{"displayName":"Example"}`},
		{"member", "block", "PATCH", item, `{"manualBlocked":true}`},
		{"member", "unblock", "PATCH", item, `{"manualBlocked":false}`},
		{"administrator", "grant", "PUT", item + "/administrator", `{"enabled":true}`},
		{"administrator", "revoke", "PUT", item + "/administrator", `{"enabled":false}`},
	} {
		args := func(o, m string) []string {
			values := []string{test.command, test.action, "--organization", o}
			if test.action == "create" {
				return append(values, "--name", "Example")
			}
			return append(values, "--member", m)
		}
		method, route, body, err := operation(args(org, member), io.Discard)
		if err != nil {
			t.Fatal(test, err)
		}
		data, err := json.Marshal(body)
		if err != nil || method != test.method || route != test.path || string(data) != test.body {
			t.Fatal(test, method, route, string(data), err)
		}
		for _, pair := range [][2]string{{"org_" + member, member}, {org, "mbr_" + org}, {org, "38e876d3-bdaa-7dc0-9ee9-69cc542b98dc"}} {
			if test.action == "create" && pair[0] == org {
				continue
			}
			if _, route, _, err := operation(args(pair[0], pair[1]), io.Discard); err == nil || route != "" {
				t.Fatal("accepted obsolete spelling", test, route)
			}
		}
	}
}
