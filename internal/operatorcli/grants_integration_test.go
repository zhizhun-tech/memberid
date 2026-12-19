//go:build integration

package operatorcli

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/oidcprovider"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestGrantOperatorCommands(t *testing.T) {
	databaseURL := testdb.Create(t)
	t.Setenv("MEMBERID_DATABASE_URL", databaseURL)
	if err := identity.Initialize(t.Context(), databaseURL); err != nil {
		t.Fatal(err)
	}
	store, err := identity.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	factor, err := store.EnsureFactor(t.Context(), "phone", "", "+12025550107")
	if err != nil {
		t.Fatal(err)
	}
	subject := factor.ID
	const client = "019535d9-3df7-49fb-b466-fa907fa17f97"
	if _, err := store.Database().Exec(t.Context(), "INSERT INTO resource_ids(id,kind,retired) VALUES($1,'oidcApplication',true)", client); err != nil {
		t.Fatal(err)
	}
	const id = "00000000-0000-4000-8000-000000000001"
	const session = "00000000-0000-4000-8000-000000000002"
	now := time.Now().UTC()
	data, err := json.Marshal(map[string]any{"id": id, "clientId": client, "sessionId": session, "factorId": subject, "factorType": "phone", "authTime": now, "absoluteExpiry": now.Add(365 * 24 * time.Hour), "scopes": []string{"openid"}, "audience": []string{"https://login.example.invalid/oauth/userinfo"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Database().Exec(t.Context(), "INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at) VALUES($1,$2,'{}',$3,$4)", session, config.SecretHash(config.RandomSecret()), now.Add(24*time.Hour), now.Add(365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Database().Exec(t.Context(), "INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,$6)", id, client, session, data, now.Add(24*time.Hour), now.Add(365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var output, diagnostic bytes.Buffer
	execute := func(args ...string) {
		t.Helper()
		output.Reset()
		if err := run(t.Context(), args, &output, &diagnostic); err != nil {
			t.Fatal(err)
		}
	}
	execute("grant", "list", "--client", client, "--subject", subject, "--limit", "1")
	var page identity.Page[oidcprovider.GrantInfo]
	if err := json.Unmarshal(output.Bytes(), &page); err != nil || len(page.Items) != 1 || page.Items[0].ID != id || page.Items[0].SubjectKind != "factor" {
		t.Fatalf("list result: %+v %v", page, err)
	}
	execute("grant", "list", "--subject-kind", "factor", "--subject", subject)
	if err := json.Unmarshal(output.Bytes(), &page); err != nil || len(page.Items) != 1 || page.Items[0].Subject != subject {
		t.Fatal("qualified factor filter failed", err)
	}
	execute("grant", "list", "--subject-kind", "member", "--subject", subject)
	if err := json.Unmarshal(output.Bytes(), &page); err != nil || len(page.Items) != 0 {
		t.Fatal("a factor grant matched the member kind", err)
	}
	execute("grant", "inspect", "--id", id)
	var info oidcprovider.GrantInfo
	if err := json.Unmarshal(output.Bytes(), &info); err != nil || info.State != "active" || info.SubjectKind != "factor" {
		t.Fatal("inspect failed", err)
	}
	execute("grant", "revoke", "--id", id)
	if err := json.Unmarshal(output.Bytes(), &info); err != nil || info.State != "revoked" {
		t.Fatal("revoke failed", err)
	}
	// The command drains its own bounded writer without installation files.
	var eventData []byte
	if err := store.Database().QueryRow(t.Context(), "SELECT data FROM authentication_events WHERE event_type='grant.revoke'").Scan(&eventData); err != nil {
		t.Fatal("CLI exited before recording revocation", err)
	}
	var event authevent.Event
	if err := json.Unmarshal(eventData, &event); err != nil || event.Actor.Kind != "operator" || event.Actor.ID != "installation" || event.Trigger != "operatorRequest" || event.GrantID != id || event.Outcome != "succeeded" || event.RequestID == "" {
		t.Fatal(event, err)
	}
	execute("grant", "revoke", "--id", id)
	var count int
	if err := store.Database().QueryRow(t.Context(), "SELECT count(*) FROM authentication_events").Scan(&count); err != nil || count != 1 {
		t.Fatal("idempotent CLI revoke created an event", err, count)
	}
	const second = "00000000-0000-4000-8000-000000000003"
	if _, err := store.Database().Exec(t.Context(), `INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at)
 SELECT $2::uuid,client_id,session_id,data||jsonb_build_object('id',$2::text),expires_at,absolute_expires_at FROM oidc_grants WHERE id=$1`, id, second); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Database().Exec(t.Context(), "ALTER TABLE authentication_events ADD CONSTRAINT event_audit_failure CHECK(false) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	execute("grant", "revoke", "--id", second)
	if err := json.Unmarshal(output.Bytes(), &info); err != nil || info.State != "revoked" || info.ID != second {
		t.Fatal("audit outage changed CLI result", err)
	}
	for _, args := range [][]string{
		{"grant", "list", "--subject-kind", "unknown"},
		{"grant", "list", "--subject-kind", "member", "--subject", "mbr_00jsckx0jw4bb31md670kvqht65"},
		{"grant"}, {"grant", "unknown"}, {"grant", "inspect"}, {"grant", "revoke", "--client", client}, {"grant", "list", "--limit", "101"}} {
		if err := run(t.Context(), args, &output, &diagnostic); err == nil {
			t.Fatalf("invalid command accepted: %v", args)
		}
	}
}
