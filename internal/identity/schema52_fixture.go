//go:build integration

package identity

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

// Schema52Fixture creates a disposable 0.6.0 installation for migration
// tests. Seed it without weakening the schema check in Open.
func Schema52Fixture(t testing.TB) *Store {
	t.Helper()
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, testdb.Create(t))
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{pool: pool}
	t.Cleanup(store.Close)
	const installation = `
        INSERT INTO organizations(id,name) VALUES(uuidv7(),'System organization');
        INSERT INTO organization_login_slugs(slug,organization_id) SELECT 'system',id FROM organizations;
        INSERT INTO installation_identities(slug,root_member_id) VALUES('system',uuidv7());`
	if _, err := pool.Exec(ctx, schema52+installation); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT system_organization_id(),root_member_id FROM installation_identities").
		Scan(ScanKey[Organization](&store.systemOrganizationID), ScanKey[Member](&store.rootMemberID)); err != nil {
		t.Fatal(err)
	}
	return store
}
