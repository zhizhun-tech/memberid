//go:build interop

package interop

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The immutable image promoted to 0.6.0. Only the isolated fixture uses it.
const sourceRelease = "ghcr.io/zhizhun-tech/memberid@sha256:ea4ceced68b7942b3c807d26c5a3ba2c40531af8f7848979ce69a26dd130e204"

func TestGitLabCutover(t *testing.T) {
	if os.Getenv("MEMBERID_INTEROP_CUTOVER") != "1" {
		t.Skip("opt in to the paired 0.6.0 rehearsal")
	}
	runGitLab(t, true)
}

type cutoverAccount struct {
	username, password, source, target string
	userID                             float64
}

func (f *gitlabFixture) startProvider(phase, mount, installation, database string) {
	name := "memberid-interop-" + phase + "-" + f.owner
	args := []string{"--network", "container:" + f.database, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--mount", mount + ",readonly", "--env", "MEMBERID_DATABASE_URL=" + database, f.image}
	if f.image == sourceRelease {
		args = append(args, "serve")
	} else {
		args = append(args, "--allow-private-listen")
	}
	f.start(name, append(args, "--directory", installation, "--listen", "0.0.0.0:18082")...)
}

func (f *gitlabFixture) rehearseCutover(gitlab, dist, candidate, mount, client string, writeProvider func(string)) {
	t := f.t
	const dir = "/configuration/installation"
	const plan = "/configuration/reviewed.json"
	const backup = "/configuration/backup"
	// Plan against the running source. The second account and password
	// bindings below deliberately change its inventory before the outage.
	const initial = "/configuration/initial.json"
	config := []string{"--mount", mount}
	f.image = candidate
	early := object(t, f.operator(config, "database", "id-migration-plan", "create", "--directory", dir, "--output-file", initial))
	f.image = sourceRelease
	organization := f.organizationID
	second := object(t, f.operator(nil, "member", "create", "--organization", organization, "--name", "Another member"))
	accounts := []cutoverAccount{{username: "memberid-test", source: f.memberID}, {username: "memberid-other", source: second["id"].(string)}}
	for i := range accounts {
		a := &accounts[i]
		a.password = strings.TrimSpace(f.operator(nil, "member", "set-password", "--organization", organization, "--member", a.source, "--username", a.username))
	}
	// Seed a second link with the same ordinary GitLab fixture operations.
	runRails := func(script string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(f.directory, "links.rb"), []byte(script), 0644); err != nil {
			t.Fatal(err)
		}
		f.docker("exec", gitlab, "gitlab-rails", "runner", "/interop/links.rb")
	}
	seed, err := os.ReadFile(filepath.Join(f.directory, "seed.rb"))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFixtureJSON(filepath.Join(f.directory, "other.json"), map[string]string{"memberId": accounts[1].source}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(f.directory, "other.json"), 0644); err != nil {
		t.Fatal(err)
	}
	runRails(strings.NewReplacer("memberid-test", "memberid-other", "member.json", "other.json").Replace(string(seed)))
	verify := func(clientID string, useTarget bool) {
		t.Helper()
		for i := range accounts {
			a := &accounts[i]
			f.memberID = a.source
			if useTarget {
				f.memberID = a.target
			}
			id := f.login(clientID, a)
			if a.userID == 0 {
				a.userID = id
			} else if id != a.userID {
				t.Fatal("GitLab account changed")
			}
		}
		if accounts[0].userID == accounts[1].userID {
			t.Fatal("two subjects resolved to one GitLab account")
		}
	}
	verify(client, false)
	t.Log("Two separate GitLab sessions completed on 0.6.0 and signed out")

	// Stop the source before taking the final snapshot. The PostgreSQL image
	// supplies pg_dump and pg_restore to the same checksummed static executable.
	f.docker("stop", "memberid-interop-source-"+f.owner)
	f.image = candidate
	base := []string{"run", "--rm", "--label", f.label(), "--network", "container:" + f.database, "--user", "65532:65532", "--mount", mount}
	tool := func(program string, args ...string) string {
		t.Helper()
		cmd := append(base, "--entrypoint", program, postgresImage)
		return f.docker(append(cmd, args...)...)
	}
	review := object(t, f.operator(config, "database", "id-migration-plan", "reconcile", "--directory", dir, "--manifest", initial, "--output-file", plan))
	digest, ok := review["manifestSha256"].(string)
	if !ok || len(digest) != 64 || digest == early["manifestSha256"] || review["added"].(float64) < 1 {
		t.Fatal("the final review missed source inventory drift")
	}
	verified := object(t, f.operator(config, "database", "id-migration-plan", "verify", "--directory", dir, "--manifest", plan))
	if verified["manifestSha256"] != digest {
		t.Fatal("reviewed digest did not verify")
	}
	t.Log("Detected source drift and verified the reconciled manifest during maintenance")
	selection := map[string]any{"issuer": issuer, "clientId": client, "organizationId": organization, "subjectKind": "member", "subjects": []string{accounts[0].source, accounts[1].source}}
	request := filepath.Join(f.directory, "request.json")
	if err := writeFixtureJSON(request, selection); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(request, 0644); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"export", "verify-export"} {
		f.operator(append(config, "--mount", "type=bind,source="+request+",target=/request.json,readonly"), "database", "id-migration-plan", action, "--directory", dir, "--manifest", plan, "--manifest-sha256", digest, "--request", "/request.json", "--mapping-file", "/configuration/export.json")
	}
	type change struct{ From, To string }
	var export struct {
		Issuer        string
		Configuration struct{ ClientID, OrganizationID change }
		Accounts      []change
	}
	if err := json.Unmarshal([]byte(tool("cat", "/configuration/export.json")), &export); err != nil || export.Issuer != issuer || len(export.Accounts) != 2 || export.Configuration.ClientID.From != client || export.Configuration.OrganizationID.From != organization {
		t.Fatal("invalid consumer export", err)
	}
	for i, row := range export.Accounts {
		if row.From != accounts[i].source || row.To == row.From || row.To == "" {
			t.Fatal("incorrect subject mapping")
		}
		accounts[i].target = row.To
	}
	next := export.Configuration.ClientID.To
	if next == client || next == "" || accounts[0].target == accounts[1].target {
		t.Fatal("invalid target identities")
	}

	// Model elapsed expiry in this disposable database only. Verify that no
	// linked login survives the transaction, even with a retained credential.
	sql := func(q string) string {
		return strings.TrimSpace(f.docker("exec", f.database, "psql", "-XAt", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c", q))
	}
	if sql("SELECT version FROM memberid_schema") != "52" {
		t.Fatal("wrong baseline")
	}
	sql("UPDATE oidc_access_tokens SET expires_at=now()-interval '1 hour'; UPDATE password_attempt_windows SET expires_at=now()-interval '1 hour'")
	upgrade := append(base, "--mount", "type=bind,source="+filepath.Join(dist, "components", "memberid-operator", "memberid-operator")+",target=/memberid,readonly", "--env", "MEMBERID_DATABASE_URL="+f.databaseURL(), "--entrypoint", "/memberid", postgresImage,
		"database", "upgrade", "--directory", dir, "--backup-directory", backup, "--maintenance-confirmed", "--manifest", plan, "--manifest-sha256", digest, "--quiet-since", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	if object(t, f.docker(upgrade...))["upgraded"] != true {
		t.Fatal("expected an upgrade")
	}
	if object(t, f.docker(upgrade...))["upgraded"] != false {
		t.Fatal("upgrade was not exactly once")
	}
	if object(t, f.operator(config, "database", "backup-check", "--backup-directory", backup))["schemaVersion"] != float64(52) {
		t.Fatal("expected a verified schema 52 backup")
	}
	if sql("SELECT version=60 AND NOT EXISTS (SELECT FROM authentication_sessions) AND NOT EXISTS (SELECT FROM oidc_grants) FROM memberid_schema") != "t" {
		t.Fatal("old access survived")
	}
	t.Log("Verified the source backup, schema 60, session retirement and no-op retry")
	f.startProvider("target", mount, dir, f.issuerDatabase(dist))
	f.waitHTTP(issuer+"/.well-known/openid-configuration", "memberid-interop-target-"+f.owner)
	switchLinks := func(back bool, clientID string) {
		t.Helper()
		rows := []map[string]any{}
		for _, a := range accounts {
			from, to := a.source, a.target
			if back {
				from, to = to, from
			}
			rows = append(rows, map[string]any{"user": a.userID, "from": from, "to": to})
		}
		links := filepath.Join(f.directory, "links.json")
		if err := writeFixtureJSON(links, rows); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(links, 0644); err != nil {
			t.Fatal(err)
		}
		f.docker("exec", gitlab, "gitlab-ctl", "stop", "puma")
		runRails(moveTestLinks)
		writeProvider(clientID)
		f.docker("exec", gitlab, "gitlab-ctl", "reconfigure")
		f.docker("exec", gitlab, "gitlab-ctl", "restart", "puma")
		f.waitHTTP(gitlabOrigin+"/users/sign_in", gitlab)
	}
	switchLinks(false, next)
	f.organizationID = export.Configuration.OrganizationID.To
	verify(next, true)
	t.Log("Both GitLab callbacks retained their distinct numeric account IDs after the UUID switch")
	f.docker("stop", "memberid-interop-target-"+f.owner)
	f.docker("exec", f.database, "createdb", "-U", "postgres", "restored")
	tool("pg_restore", "--exit-on-error", "--single-transaction", "--no-owner", "--no-acl", "-h", "127.0.0.1", "-U", "postgres", "-d", "restored", backup+"/database.dump")
	recovery := append(base, "--mount", "type=bind,source="+filepath.Join(dist, "docs", "recovery-sessions.sql")+",target=/recovery.sql,readonly",
		"--entrypoint", "psql", postgresImage, "-X", "-h", "127.0.0.1", "-U", "postgres", "-d", "restored", "--set", "ON_ERROR_STOP=1", "-f", "/recovery.sql")
	f.docker(recovery...)
	tool("cp", "-R", backup+"/installation", "/configuration/restored")
	f.image = sourceRelease
	f.startProvider("restored", mount, "/configuration/restored", strings.Replace(f.databaseURL(), "/postgres?", "/restored?", 1))
	f.waitHTTP(issuer+"/.well-known/openid-configuration", "memberid-interop-restored-"+f.owner)
	switchLinks(true, client)
	f.organizationID = organization
	verify(client, false)
	t.Log("Both original GitLab accounts authenticated with the restored 0.6.0 database and installation")
}

// This fixture owns exactly two links. Restrict the operation to those
// synthetic accounts and verify the full link set in each direction.
const moveTestLinks = `rows = JSON.parse(File.read('/interop/links.json'))
Identity.transaction do
  links = Identity.where(provider: 'openid_connect')
  expected = rows.map { |r| [r.fetch('user'), r.fetch('from')] }.sort
  raise 'unexpected source links' unless links.lock.pluck(:user_id, :extern_uid).sort == expected
  rows.each do |r|
    links.find_by!(user_id: r.fetch('user'), extern_uid: r.fetch('from')).update!(extern_uid: r.fetch('to'))
  end
  targets = rows.map { |r| [r.fetch('user'), r.fetch('to')] }.sort
  raise 'unexpected target links' unless links.pluck(:user_id, :extern_uid).sort == targets
end
`
