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
	if p, err := readWorkProfile(ctx, s.pool, org.ID, person.ID); err != nil || p != (MemberWorkProfile{}) {
		t.Fatal("existing member lost or populated", p, err)
	}
}
