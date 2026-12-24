//go:build integration

package operatorcli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestPortalDatabaseLifecycle(t *testing.T) {
	ctx := t.Context()
	t.Setenv("MEMBERID_DATABASE_URL", "")
	admin, err := pgx.Connect(ctx, testdb.Create(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close(context.Background()) })
	exec := func(conn *pgx.Conn, sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	role := func() *url.Userinfo {
		name := "portal_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		password := rand.Text()
		exec(admin, "CREATE ROLE "+name+" LOGIN PASSWORD $1", pgx.QueryExecModeSimpleProtocol, password)
		t.Cleanup(func() {
			if _, err := admin.Exec(context.Background(), "DROP ROLE "+name); err != nil {
				t.Error(err)
			}
		})
		return url.UserPassword(name, password)
	}
	owner, runtime, issuer, management := role(), role(), role(), role()
	database := func() *url.URL {
		u, err := url.Parse(testdb.Create(t))
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	core, source, target, legacy := database(), database(), database(), database()
	name := func(db *url.URL) string { return strings.TrimPrefix(db.Path, "/") }
	dsn := func(db *url.URL, who *url.Userinfo) string {
		profile := *db
		profile.User = who
		return profile.String()
	}
	for _, db := range []*url.URL{source, target, legacy} {
		exec(admin, "ALTER DATABASE "+name(db)+" OWNER TO "+owner.Username())
		exec(admin, "REVOKE ALL ON DATABASE "+name(db)+" FROM PUBLIC")
		exec(admin, "GRANT CONNECT ON DATABASE "+name(db)+" TO "+runtime.Username())
	}
	base := t.TempDir()
	directory, backup, restored := filepath.Join(base, "portal"), filepath.Join(base, "backup"), filepath.Join(base, "restored")
	command := func(success bool, db, version string, args ...string) portalstore.Result {
		t.Helper()
		t.Setenv("MEMBERID_BFF_DATABASE_URL", db)
		var out bytes.Buffer
		err := Run(ctx, append([]string{"bff"}, args...), &out, io.Discard, version)
		if !success {
			if err == nil || out.Len() != 0 {
				t.Fatalf("%v unexpectedly succeeded: %v %s", args, err, out.String())
			}
			return portalstore.Result{}
		}
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var r portalstore.Result
		if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Version != portalstore.SchemaVersion() {
			t.Fatal(out.String(), err)
		}
		return r
	}
	create := []string{"init", "--runtime-role", runtime.Username(), "--directory", directory, "--core-database", name(core)}
	ownerURL, runtimeURL := dsn(source, owner), dsn(source, runtime)
	command(false, ownerURL, "test", create...) // inherited PUBLIC access to core
	exec(admin, "REVOKE ALL ON DATABASE "+name(core)+" FROM PUBLIC")
	for _, user := range []*url.Userinfo{issuer, management} {
		exec(admin, "GRANT CONNECT ON DATABASE "+name(core)+" TO "+user.Username())
	}
	command(true, ownerURL, "test", create...)
	command(false, ownerURL, "test", create...)
	check := []string{"check", "--directory", directory}
	command(true, runtimeURL, "test", check...)
	command(false, ownerURL, "test", check...)
	command(false, "", "test", check...)
	if err := os.WriteFile(filepath.Join(directory, "memberid.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	command(false, runtimeURL, "test", check...)
	if err := os.Remove(filepath.Join(directory, "memberid.json")); err != nil {
		t.Fatal(err)
	}
	exec(admin, "GRANT CONNECT ON DATABASE "+name(source)+" TO PUBLIC")
	command(false, runtimeURL, "test", check...)
	exec(admin, "REVOKE CONNECT ON DATABASE "+name(source)+" FROM PUBLIC")
	for _, db := range []string{dsn(core, runtime), dsn(core, owner), dsn(source, issuer), dsn(source, management)} {
		conn, err := pgx.Connect(ctx, db)
		if err == nil {
			conn.Close(ctx)
			t.Fatal("cross-database login succeeded")
		}
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatal("expected permission denied for cross-database login", err)
		}
	}
	connect := func(db string) *pgx.Conn {
		t.Helper()
		conn, err := pgx.Connect(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close(context.Background()) })
		return conn
	}
	limited := connect(runtimeURL)
	for _, sql := range []string{"CREATE TABLE admin_portal.extra(id int)", "UPDATE admin_portal.schema_history SET version=2", "TRUNCATE admin_portal.sessions", "UPDATE admin_portal.sessions SET authenticated_at=now()", "UPDATE admin_portal.sessions SET logout_hash=grant_hash", "UPDATE admin_portal.logout_receipts SET expires_at=now()"} {
		var pg *pgconn.PgError
		if _, err := limited.Exec(ctx, sql); !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatal(sql, err)
		}
	}
	limited.Close(ctx)
	keyfile := filepath.Join(directory, "portal-store.json")
	original, err := os.ReadFile(keyfile)
	if err != nil {
		t.Fatal(err)
	}
	var key struct {
		Runtime string `json:"runtimeRole"`
		Core    string `json:"coreDatabase"`
		Key     []byte `json:"key"`
	}
	if err := json.Unmarshal(original, &key); err != nil {
		t.Fatal(err)
	}
	key.Key[0] ^= 1
	wrong, _ := json.Marshal(key)
	if err := os.WriteFile(keyfile, wrong, 0600); err != nil {
		t.Fatal(err)
	}
	command(false, runtimeURL, "test", check...)
	if err := os.WriteFile(keyfile, original, 0600); err != nil {
		t.Fatal(err)
	}
	operator := connect(ownerURL)
	exec(operator, "GRANT UPDATE (authenticated_at) ON admin_portal.sessions TO "+runtime.Username())
	command(false, runtimeURL, "test", check...)
	exec(operator, "REVOKE UPDATE (authenticated_at) ON admin_portal.sessions FROM "+runtime.Username())
	exec(operator, "UPDATE admin_portal.schema_history SET version=99,backup_id='test',backup_sha256=repeat('a',64) WHERE version=1")
	command(false, runtimeURL, "test", check...)
	exec(operator, "UPDATE admin_portal.schema_history SET version=1,backup_id=NULL,backup_sha256=NULL WHERE version=99")
	const toggleChecksum = "UPDATE admin_portal.schema_history SET sql_sha256=set_byte(sql_sha256,0,1 # get_byte(sql_sha256,0))"
	exec(operator, toggleChecksum)
	command(false, runtimeURL, "test", check...)
	exec(operator, toggleChecksum)
	operator.Close(ctx)

	open := func(db, dir string) *portalstore.Store {
		t.Helper()
		store, err := portalstore.Open(ctx, db, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(store.Close)
		return store
	}
	a, b := open(runtimeURL, directory), open(runtimeURL, directory)
	testPortalSessions(t, a, b, connect(ownerURL))
	save := []string{"--directory", directory, "--backup-directory", backup, "--maintenance-confirmed"}
	command(false, ownerURL, "test", append([]string{"backup"}, save...)...)
	a.Close()
	b.Close()
	result := command(true, ownerURL, "test", append([]string{"upgrade"}, save...)...)
	if result.Upgraded || result.Backup != nil {
		t.Fatal("current version upgraded", result)
	}
	command(false, ownerURL, "test", "backup", "--directory", directory, "--backup-directory", backup)
	receipt := command(true, ownerURL, "test", append([]string{"backup"}, save...)...).Backup
	if receipt == nil || receipt.ID == "" || len(receipt.SHA256) != 64 {
		t.Fatal("no receipt")
	}
	verify := []string{"backup-check", "--backup-directory", backup}
	command(false, "", "different-release", verify...)
	if got := command(true, "", "test", verify...).Backup; got == nil || *got != *receipt {
		t.Fatal("receipt mismatch")
	}
	if err := run(ctx, []string{"database", "backup-check", "--backup-directory", backup}, io.Discard, io.Discard); err == nil {
		t.Fatal("core accepted portal backup")
	}
	recoverArgs := []string{"recover", "--directory", restored, "--backup-directory", backup, "--maintenance-confirmed"}
	command(false, ownerURL, "test", recoverArgs...) // never replace an installation
	command(false, dsn(target, owner), "test", "recover", "--directory", filepath.Join(backup, "installation", "copy"), "--backup-directory", backup, "--maintenance-confirmed")
	command(true, dsn(target, owner), "test", recoverArgs...)
	command(true, dsn(target, runtime), "test", "check", "--directory", restored)
	recovered := open(dsn(target, runtime), restored)
	for _, secret := range []string{"uncertain", "ordinary"} {
		if _, err := recovered.Session(ctx, secret); !errors.Is(err, portalstore.ErrSession) {
			t.Fatal("restored a session", err)
		}
		if _, err := recovered.BeginRefresh(ctx, secret, 1); !errors.Is(err, portalstore.ErrRotation) {
			t.Fatal("retried a refresh", err)
		}
	}
	if _, err := recovered.ConsumeLogin(ctx, "pending", "browser"); !errors.Is(err, portalstore.ErrLogin) {
		t.Fatal("restored pending login", err)
	}
	pending, err := recovered.Revocations(ctx)
	if err != nil || len(pending) != 1 || pending[0].Token != "revoked-token" {
		t.Fatal("missing protected revocation", err)
	}
	if err := recovered.ConfirmRevocation(ctx, pending[0].ID); err != nil {
		t.Fatal(err)
	}
	if work, err := recovered.Revocations(ctx); err != nil || len(work) != 0 {
		t.Fatal("confirmed work remained", err)
	}
	live := open(runtimeURL, directory)
	if got, err := live.Session(ctx, "ordinary"); err != nil || got.Access == "" {
		t.Fatal("backup altered a live session", err)
	}
	if current, err := live.Session(ctx, "uncertain"); err != nil || current.RotatingSince == nil {
		t.Fatal("restart lost in-flight claim", err)
	}
	live.Close()
	// Populate the frozen schema from genuine encrypted fixtures, including
	// an in-flight rotation and a pending login. Keep the source untouched.
	baseline, err := os.ReadFile("../portalstore/0001_portal.sql")
	if err != nil {
		t.Fatal(err)
	}
	one, populated := connect(dsn(legacy, owner)), connect(ownerURL)
	exec(one, string(baseline))
	copyRows := func(table, fields, filter string) {
		t.Helper()
		rows, err := populated.Query(ctx, "SELECT "+fields+" FROM admin_portal."+table+" WHERE "+filter)
		if err != nil {
			t.Fatal(err)
		}
		values, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([]any, error) { return r.Values() })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := one.CopyFrom(ctx, pgx.Identifier{"admin_portal", table}, strings.Split(fields, ","), pgx.CopyFromRows(values)); err != nil {
			t.Fatal(err)
		}
	}
	copyRows("schema_history", "version,sql_sha256,settings_sha256,applied_at", "version=1")
	copyRows("sessions", "secret_hash,grant_hash,logout_hash,sealed,authenticated_at,absolute_expires_at,expires_at,generation,rotation_id,rotating_since", "true")
	copyRows("logins", "state_hash,browser_hash,sealed,expires_at", "expires_at>clock_timestamp()")
	one.Close(ctx)
	populated.Close(ctx)
	upgradePath := filepath.Join(base, "v1-backup")
	upgrade := command(true, dsn(legacy, owner), "test", "upgrade", "--directory", directory, "--backup-directory", upgradePath, "--source-version", "test", "--maintenance-confirmed")
	if !upgrade.Upgraded || upgrade.Backup == nil {
		t.Fatal("missing schema 1 upgrade receipt")
	}
	// The pre-upgrade backup belongs to the schema 1 binary.
	command(false, "", "test", "backup-check", "--backup-directory", upgradePath)
	upgraded := open(dsn(legacy, runtime), directory)
	if current, err := upgraded.Session(ctx, "ordinary"); err != nil || current.Access != "updated" || !current.Active || current.Generation != 2 {
		t.Fatal("upgrade changed the active grant", err)
	}
	if current, err := upgraded.Session(ctx, "uncertain"); err != nil || current.RotatingSince == nil {
		t.Fatal("upgrade lost refresh claim", err)
	}
	if _, err := upgraded.ConsumeLogin(ctx, "pending", "browser"); err != nil {
		t.Fatal("upgrade lost pending login", err)
	}
	one = connect(dsn(legacy, owner))
	var receiptSaved bool
	if err := one.QueryRow(ctx, "SELECT backup_id=$1 AND backup_sha256=$2 FROM admin_portal.schema_history WHERE version=2", upgrade.Backup.ID, upgrade.Backup.SHA256).Scan(&receiptSaved); err != nil || !receiptSaved {
		t.Fatal("missing upgrade evidence", err)
	}
	testBrowserSelection(t, upgraded, open(dsn(legacy, runtime), directory), one)
	if err := os.WriteFile(filepath.Join(backup, "installation", "portal-store.json"), wrong, 0600); err != nil {
		t.Fatal(err)
	}
	command(false, "", "test", verify...)
}

func testBrowserSelection(t *testing.T, a, b *portalstore.Store, db *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	original, err := a.Session(ctx, "ordinary")
	if err != nil {
		t.Fatal(err)
	}
	login, err := a.BindLogin(ctx, "/", "ordinary")
	if err != nil {
		t.Fatal(err)
	}
	actor := original.Identity
	actor.Subject, actor.GrantID, actor.SID, actor.CSRF = uuid.NewString(), uuid.NewString(), uuid.NewString(), rand.Text()
	now := time.Now()
	tokens := portalstore.Tokens{Access: rand.Text(), Refresh: rand.Text(), AccessExpiresAt: now.Add(time.Hour)}
	if err := a.CreateSession(ctx, login, "both", actor, tokens, now, now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Session(ctx, "ordinary"); !errors.Is(err, portalstore.ErrSession) {
		t.Fatal("old cookie accepted", err)
	}
	saved, err := a.Accounts(ctx, "both")
	if err != nil || len(saved) != 2 || !saved[0].Active || saved[1].Active || saved[0].GrantID != original.GrantID || saved[0].CSRF == original.CSRF || !saved[0].ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatal("add changed the source grant", err)
	}
	// Race two replicas holding the same browser snapshot.
	type outcome struct {
		secret string
		err    error
	}
	results := make(chan outcome, 2)
	for _, store := range []*portalstore.Store{a, b} {
		go func() {
			next := rand.Text()
			results <- outcome{next, store.Activate(ctx, "both", next, original.GrantID, saved[1])}
		}()
	}
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, portalstore.ErrSession) {
		t.Fatal("switch was not atomic", winner.err, loser.err)
	}
	saved, err = b.Accounts(ctx, winner.secret)
	if err != nil || len(saved) != 2 || saved[0].GrantID != actor.GrantID || !saved[1].AbsoluteExpiresAt.Equal(original.AbsoluteExpiresAt) {
		t.Fatal("switched grant or original deadline", err)
	}
	if _, err := db.Exec(ctx, "UPDATE admin_portal.sessions SET expires_at=statement_timestamp() WHERE NOT active"); err != nil {
		t.Fatal(err)
	}
	if err := a.Activate(ctx, winner.secret, "unexpected", actor.GrantID, saved[1]); !errors.Is(err, portalstore.ErrSession) {
		t.Fatal("expired target accepted", err)
	}
	if current, err := b.Session(ctx, winner.secret); err != nil || current.GrantID != actor.GrantID {
		t.Fatal("failed switch lost source", err)
	}
}

func testPortalReviews(t *testing.T, a, b *portalstore.Store, login portalstore.Login) {
	t.Helper()
	ctx := t.Context()
	login.Action, login.Digest = "verify", rand.Text()
	review := portalstore.Review{Tokens: portalstore.Tokens{Refresh: rand.Text()}, AuthenticatedAt: time.Now()}
	for _, state := range []string{"cancelled", "abandoned"} {
		if err := a.BeginLogin(ctx, state, "browser", login, 12*time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := b.StageAction(ctx, state, "browser", "code"); err != nil {
			t.Fatal(err)
		}
		if got, err := a.TakeAction(ctx, state, "browser"); err != nil || got.Code != "code" {
			t.Fatal("exchange", err)
		}
		if err := b.StageAction(ctx, state, "browser", "another"); !errors.Is(err, portalstore.ErrLogin) {
			t.Fatal("restaged code", err)
		}
		if state == "cancelled" {
			if _, err := b.ConsumeReview(ctx, state, "browser"); err != nil {
				t.Fatal(err)
			}
			if err := a.SaveReview(ctx, state, "browser", review); !errors.Is(err, portalstore.ErrLogin) {
				t.Fatal("restored cancelled review", err)
			}
			continue
		}
		review.AuthenticatedAt = time.Now().Add(-5 * time.Minute)
		if err := a.SaveReview(ctx, state, "browser", review); err != nil {
			t.Fatal(err)
		}
		if _, err := b.ConsumeReview(ctx, state, "browser"); !errors.Is(err, portalstore.ErrLogin) {
			t.Fatal("accepted expired review", err)
		}
		if err := b.Cleanup(ctx); err != nil {
			t.Fatal(err)
		}
		queue, err := a.Revocations(ctx)
		if err != nil || len(queue) != 1 || queue[0].Token != review.Refresh {
			t.Fatal("missing abandoned grant", err)
		}
		if err := a.ConfirmRevocation(ctx, queue[0].ID); err != nil {
			t.Fatal(err)
		}
	}
}

func testPortalSessions(t *testing.T, a, b *portalstore.Store, operator *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	defer operator.Close(ctx)
	require := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	login := portalstore.Login{Issuer: "https://id.example.test", Callback: "https://portal.example.test/auth/callback", Verifier: rand.Text(), Nonce: rand.Text(), ReturnTo: "/settings"}
	require(a.BeginLogin(ctx, "transaction", "browser", login, 12*time.Minute))
	if _, err := b.ConsumeLogin(ctx, "transaction", "other"); !errors.Is(err, portalstore.ErrLogin) {
		t.Fatal(err)
	}
	if got, err := b.ConsumeLogin(ctx, "transaction", "browser"); err != nil || got != login {
		t.Fatal("login binding", err)
	}
	if _, err := a.ConsumeLogin(ctx, "transaction", "browser"); !errors.Is(err, portalstore.ErrLogin) {
		t.Fatal("login replay", err)
	}
	testPortalReviews(t, a, b, login)
	require(a.BeginLogin(ctx, "pending", "browser", login, 12*time.Minute))
	var sealed []byte
	var remaining float64
	require(operator.QueryRow(ctx, `SELECT sealed,extract(epoch from expires_at-clock_timestamp()) FROM admin_portal.logins`).Scan(&sealed, &remaining))
	if bytes.Contains(sealed, []byte(login.Verifier)) || remaining < 690 || remaining > 720 {
		t.Fatal("login protection", remaining)
	}
	now := time.Now().UTC().Truncate(time.Second)
	create := func(secret, refresh string) {
		t.Helper()
		actor := portalstore.Identity{Issuer: login.Issuer, ClientID: "example", Subject: uuid.NewString(), SID: uuid.NewString(), GrantID: uuid.NewString(), CSRF: "synthetic-csrf"}
		tokens := portalstore.Tokens{Access: "synthetic-access", Refresh: refresh, AccessExpiresAt: now.Add(time.Minute)}
		require(a.CreateSession(ctx, portalstore.Login{}, secret, actor, tokens, now, now.Add(48*time.Hour)))
	}
	create("uncertain", "synthetic-refresh")
	var lookup []byte
	require(operator.QueryRow(ctx, "SELECT secret_hash,sealed FROM admin_portal.sessions").Scan(&lookup, &sealed))
	if len(lookup) != 32 || bytes.Contains(lookup, []byte("uncertain")) || bytes.Contains(sealed, []byte("synthetic-")) {
		t.Fatal("plaintext session state")
	}
	_, err := operator.Exec(ctx, "UPDATE admin_portal.sessions SET sealed=set_byte(sealed,0,1 # get_byte(sealed,0))")
	require(err)
	if _, err := a.Session(ctx, "uncertain"); !errors.Is(err, portalstore.ErrBinding) {
		t.Fatal("accepted corrupt session", err)
	}
	_, err = operator.Exec(ctx, "UPDATE admin_portal.sessions SET sealed=$1", sealed)
	require(err)
	session, err := b.Session(ctx, "uncertain")
	require(err)
	if session.CSRF != "synthetic-csrf" || !session.AbsoluteExpiresAt.Equal(now.Add(24*time.Hour)) || session.ExpiresAt.Sub(session.ServerTime) > 4*time.Hour {
		t.Fatal("session binding or deadline")
	}
	again, err := b.Session(ctx, "uncertain")
	require(err)
	if !again.ExpiresAt.Equal(session.ExpiresAt) {
		t.Fatal("probe extended idle deadline")
	}
	require(a.RecordActivity(ctx, "uncertain"))
	results := make(chan error, 2)
	for _, s := range []*portalstore.Store{a, b} {
		go func() {
			claim, err := s.BeginRefresh(ctx, "uncertain", session.Generation)
			if err == nil && claim.Token != "synthetic-refresh" {
				err = errors.New("bad rotation token")
			}
			results <- err
		}()
	}
	first, second := <-results, <-results
	if first == nil {
		first, second = second, first
	}
	if !errors.Is(first, portalstore.ErrRotation) || second != nil {
		t.Fatal(first, second)
	}
	blocked, err := b.Session(ctx, "uncertain")
	if err != nil || blocked.RotatingSince == nil || blocked.Access != "" {
		t.Fatal("uncertain exchange not blocked", err)
	}
	create("ordinary", "second-grant")
	claim, err := b.BeginRefresh(ctx, "ordinary", 1)
	require(err)
	next := portalstore.Tokens{Access: "updated", Refresh: "rotated", AccessExpiresAt: now.Add(10 * time.Minute)}
	// Simulate a replica disappearing with an unfinished exchange.
	stale := claim
	_, err = operator.Exec(ctx, "UPDATE admin_portal.sessions SET rotating_since=clock_timestamp()-interval '17 seconds' WHERE secret_hash=sha256('ordinary'::bytea)")
	require(err)
	claim, err = a.BeginRefresh(ctx, "ordinary", 1)
	require(err)
	if claim.Token != "second-grant" {
		t.Fatal("lost prior credential")
	}
	if err := b.FinishRefresh(ctx, stale, next, now.Add(time.Hour)); !errors.Is(err, portalstore.ErrRotation) {
		t.Fatal("late writer replaced a newer claim", err)
	}
	require(b.RejectRefresh(ctx, stale))
	require(b.FinishRefresh(ctx, claim, next, now.Add(time.Hour)))
	if err := a.ReleaseRefresh(ctx, stale); !errors.Is(err, portalstore.ErrRotation) {
		t.Fatal("late failure restored old credentials", err)
	}
	if err := a.FinishRefresh(ctx, claim, next, now.Add(time.Hour)); !errors.Is(err, portalstore.ErrRotation) {
		t.Fatal("rotation replay", err)
	}
	if _, err := a.BeginRefresh(ctx, "ordinary", 1); !errors.Is(err, portalstore.ErrRotation) {
		t.Fatal("stale claim", err)
	}
	valid, err := a.Session(ctx, "ordinary")
	if err != nil || valid.Generation != 2 || valid.Access != "updated" || !valid.AuthenticatedAt.Equal(now) || !valid.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatal("post-rotation deadlines", err)
	}
	create("signed-out", "revoked-token")
	claim, err = a.BeginRefresh(ctx, "signed-out", 1)
	require(err)
	_, err = b.Logout(ctx, "signed-out")
	require(err)
	if err := a.FinishRefresh(ctx, claim, next, now.Add(time.Hour)); !errors.Is(err, portalstore.ErrRotation) {
		t.Fatal("logout reversed", err)
	}
	_, err = operator.Exec(ctx, `INSERT INTO admin_portal.logins SELECT sha256(i::text::bytea),sha256('expired'),''::bytea,now()-interval '1 second' FROM generate_series(1,101) i`)
	require(err)
	require(a.Cleanup(ctx))
	var left int
	require(operator.QueryRow(ctx, "SELECT count(*) FROM admin_portal.logins WHERE expires_at<now()").Scan(&left))
	if left != 1 {
		t.Fatal("unbounded cleanup", left)
	}
}
