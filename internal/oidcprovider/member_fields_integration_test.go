//go:build integration

package oidcprovider

import (
	"fmt"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func fieldPath(org string) string { return appRoot + org + "/member-fields" }
func valuesPath(m identity.Member) string {
	return appRoot + m.OrganizationID + "/members/" + m.ID + "/custom-fields"
}

func (a *accessFixture) field(org, key string) map[string]any {
	for _, item := range a.manage("GET", fieldPath(org), "", 200)["items"].([]any) {
		f := item.(map[string]any)
		if f["key"] == key {
			return f
		}
	}
	return nil
}

func (a *accessFixture) setField(m identity.Member, id, value string, revision, status int) map[string]any {
	return a.manage("PUT", valuesPath(m), fmt.Sprintf(`{"fieldId":%q,"value":%q,"revision":%d}`, id, value, revision), status)
}
func (a *accessFixture) deleteField(org string, f map[string]any, status int) {
	a.manage("POST", fieldPath(org)+"/delete", fmt.Sprintf(`{"id":%q,"review":%q}`, f["id"], f["review"]), status)
}

func TestOrganizationMemberFields(t *testing.T) {
	a := newAccessFixture(t)
	m, n := a.member, a.otherMember
	second, err := a.store.CreateMember(t.Context(), identity.OperatorPrincipal(), m.OrganizationID, "Second")
	if err != nil {
		t.Fatal(err)
	}
	org := m.OrganizationID
	path := fieldPath(org)
	const create = `{"key":"staff_code","label":"Staff"}`
	a.manage("POST", path, `{"key":"a bad key","label":"Staff"}`, 400)
	first := a.manage("POST", path, create, 200)
	id := first["id"].(string)
	a.manage("POST", path, create, 409)
	away := a.manage("POST", fieldPath(n.OrganizationID), create, 200)["id"].(string)
	keep := a.manage("POST", path, `{"key":"keep","label":"Other"}`, 200)["id"].(string)
	a.setField(n, id, "foreign", 0, 404)
	a.setField(m, away, "foreign", 0, 404)
	a.manage("GET", appRoot+org+"/members/"+n.ID+"/custom-fields", "", 404)
	a.setField(m, keep, "kept", 0, 200)
	a.setField(n, away, "other", 0, 200)
	a.setField(m, id, "private-007", 0, 200)
	a.setField(second, id, "private-009", 0, 200)
	a.deleteField(org, first, 409)
	a.deleteField(n.OrganizationID, first, 404)
	if got := a.setField(m, id, "private-007", 1, 200); got["revision"] != float64(1) {
		t.Fatal(got)
	}
	a.setField(m, id, "", 1, 200)
	a.setField(m, id, "repeat", 0, 409)
	a.setField(m, id, "private-008", 2, 200)
	rename := fmt.Sprintf(`{"id":%q,"label":"Badge","revision":1}`, id)
	a.manage("PUT", path, rename, 200)
	a.manage("PUT", path, rename, 409)
	a.manage("PUT", path, fmt.Sprintf(`{"id":%q,"key":"alias","label":"Badge","revision":2}`, id), 400)
	a.manage("PUT", path, fmt.Sprintf(`{"id":%q,"label":"Badge","revision":2}`, id), 200)
	current := a.field(org, "staff_code")
	if current["id"] != id || current["revision"] != float64(2) || current["valueCount"] != float64(2) {
		t.Fatal(current)
	}
	check := func(m identity.Member, key, id, value string) {
		t.Helper()
		for _, row := range a.manage("GET", valuesPath(m), "", 200)["items"].([]any) {
			v := row.(map[string]any)
			if v["key"] == key && v["value"] == value && v["fieldId"] == id {
				return
			}
		}
		t.Fatal("missing local value", key)
	}
	check(m, "staff_code", id, "private-008")
	check(second, "staff_code", id, "private-009")
	a.deleteField(org, current, 200)
	if a.field(org, "staff_code") != nil {
		t.Fatal("deleted definition still listed")
	}
	fresh := a.manage("POST", path, create, 200)["id"].(string)
	if fresh == id || fresh == away {
		t.Fatal("reused field identity")
	}
	a.deleteField(org, current, 404)
	a.setField(m, id, "resurrect", 3, 404)
	check(second, "staff_code", fresh, "")
	check(m, "staff_code", fresh, "")
	check(m, "keep", keep, "kept")
	check(n, "staff_code", away, "other")
	var valid bool
	err = a.store.Database().QueryRow(t.Context(), `SELECT
 NOT EXISTS(SELECT FROM member_field_values WHERE field_id=$1) AND
 (SELECT count(*)=4 AND bool_and(changes::text NOT LIKE '%private-%') FROM management_events
 WHERE action='member.customField.update' AND changes->>'fieldId'=$1::uuid::text) AND
 (SELECT count(*)=1 FROM management_events WHERE action='memberField.update' AND changes->>'id'=$1::uuid::text) AND
 (SELECT count(*)=1 FROM management_events WHERE action='memberField.delete' AND changes->>'id'=$1::uuid::text AND changes->>'deletedValues'='2')`, id).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("retained values or wrong audit", err)
	}
}
