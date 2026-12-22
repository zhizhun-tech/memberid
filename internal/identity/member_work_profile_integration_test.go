//go:build integration

package identity

import "testing"

func TestWorkProfileUpgrade(t *testing.T) {
	ctx, old := t.Context(), Schema58Fixture(t)
	org, person := organizationAndMember(t, old)
	dsn := old.pool.Config().ConnString()
	old.Close()
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var clean bool
	if err := s.pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM member_fields) AND NOT EXISTS(SELECT FROM member_field_values)
	FROM members WHERE id=$1 AND organization_id=$2`, person.ID, org.ID).Scan(&clean); err != nil || !clean {
		t.Fatal("unexpected local field data after upgrade", err)
	}
	if p, err := readWorkProfile(ctx, s.pool, org.ID, person.ID); err != nil || p != (MemberWorkProfile{}) {
		t.Fatal("existing member lost or populated", p, err)
	}
}
