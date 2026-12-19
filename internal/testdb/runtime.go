//go:build integration

package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RuntimeRoles grants the deployed permissions to random logins on this test's own database.
func RuntimeRoles(t *testing.T, ownerURL string, db *pgxpool.Pool) (string, string) {
	t.Helper()
	ctx := t.Context()
	var permitted bool
	if err := db.QueryRow(ctx, "SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname=current_user").Scan(&permitted); err != nil {
		t.Fatal(err)
	}
	if !permitted {
		return "", ""
	}
	script, err := os.ReadFile("../../scripts/runtime-grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	grants := string(script)
	login := func(kind string) string {
		t.Helper()
		var random [12]byte
		if _, err := rand.Read(random[:]); err != nil {
			t.Fatal(err)
		}
		name := "test_" + kind + "_" + hex.EncodeToString(random[:])
		role := pgx.Identifier{name}.Sanitize()
		password := rand.Text()
		if _, err := db.Exec(ctx, "CREATE ROLE "+role+" LOGIN PASSWORD $1", pgx.QueryExecModeSimpleProtocol, password); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := db.Exec(context.Background(), "DROP OWNED BY "+role+"; DROP ROLE "+role); err != nil {
				t.Error(err)
			}
		})
		grants = strings.ReplaceAll(grants, `:"`+kind+`_role"`, role)
		u, err := url.Parse(ownerURL)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(name, password)
		return u.String()
	}
	issuer, api := login("identity"), login("management")
	if _, err := db.Exec(ctx, grants); err != nil {
		t.Fatal(err)
	}
	return issuer, api
}
