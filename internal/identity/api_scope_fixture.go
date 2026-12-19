//go:build integration

package identity

import (
	"testing"

	"github.com/jackc/pgx/v5"
)

// SetAPIScopeFixture installs synthetic selections for protocol tests without
// exposing a management operation or enabling edits in the running service.
func SetAPIScopeFixture(t testing.TB, s *Store, org, client, resource, scope string, selected bool, members, groups []string) {
	t.Helper()
	ctx := t.Context()
	app := ParseKey[OIDCApplication](client)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := lockAdmissionApplication(ctx, tx, app, "oidc"); err != nil {
			return err
		}
		return replaceAPIScopePolicy(ctx, tx, ParseKey[Organization](org), app, ParseKey[APIResource](resource), scope, selected, members, groups)
	})
	if err != nil {
		t.Fatal(err)
	}
}
