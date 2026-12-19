//go:build integration

package identity

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

// The synthetic 0.6.0 fixture uses the source codec when seeding old
// tables. Only sequential integration tests may change this test setting.
var currentFormat = canonical

func useSourceFormat(t testing.TB) {
	t.Helper()
	previous := currentFormat
	currentFormat = source52
	t.Cleanup(func() { currentFormat = previous })
}

// Schema52Fixture creates a disposable 0.6.0 installation for migration
// tests. Seed it without weakening the schema check in Open.
func Schema52Fixture(t testing.TB) *Store {
	t.Helper()
	useSourceFormat(t)
	return historicalStore(t, schema52+`
        INSERT INTO organizations(id,name) VALUES(uuidv7(),'System organization');
        INSERT INTO organization_login_slugs(slug,organization_id) SELECT 'system',id FROM organizations;
        INSERT INTO installation_identities(slug,root_member_id) VALUES('system',uuidv7());`)
}

// Schema58Fixture seeds the last released directory and token definitions.
func Schema58Fixture(t testing.TB) *Store {
	t.Helper()
	return historicalStore(t, schema52+"\n"+fresh53+"\n"+upgrade54+"\n"+upgrade55+"\n"+upgrade56+"\n"+upgrade57+"\n"+upgrade58+`
        INSERT INTO organizations(id,display_name) VALUES(gen_random_uuid(),'System organization');
        INSERT INTO organization_login_slugs(slug,organization_id) SELECT 'system',id FROM organizations;
        INSERT INTO installation_identities(slug,root_member_id) VALUES('system',gen_random_uuid());
        INSERT INTO resource_ids(id,kind,retired) SELECT root_member_id,'member',true FROM installation_identities;`)
}

func historicalStore(t testing.TB, schema string) *Store {
	t.Helper()
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, testdb.Create(t))
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{pool: pool}
	t.Cleanup(store.Close)
	if _, err := pool.Exec(ctx, schema); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT system_organization_id(),root_member_id FROM installation_identities").
		Scan(ScanKey[Organization](&store.systemOrganizationID), ScanKey[Member](&store.rootMemberID)); err != nil {
		t.Fatal(err)
	}
	return store
}

// openSource52 inspects a synthetic historical checkpoint. It deliberately
// bypasses service startup, which only accepts the current schema.
func openSource52(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	store := &Store{pool: pool}
	err = pool.QueryRow(ctx, "SELECT system_organization_id(),root_member_id FROM installation_identities,memberid_schema WHERE version=52").Scan(ScanKey[Organization](&store.systemOrganizationID), ScanKey[Member](&store.rootMemberID))
	if err != nil {
		pool.Close()
		return nil, err
	}
	return store, nil
}
