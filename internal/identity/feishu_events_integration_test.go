//go:build integration

package identity

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/feishu"
)

func feishuRequest(t *testing.T, keys DirectoryCallbackInput, plain string) (http.Header, []byte) {
	t.Helper()
	key := sha256.Sum256([]byte(keys.EncryptionKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, aes.BlockSize)
	rand.Read(iv)
	n := aes.BlockSize - len(plain)%aes.BlockSize
	buf := append([]byte(plain), bytes.Repeat([]byte{byte(n)}, n)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(buf, buf)
	body, _ := json.Marshal(map[string]string{"encrypt": base64.StdEncoding.EncodeToString(append(iv, buf...))})
	headers := make(http.Header)
	headers.Set("X-Lark-Request-Timestamp", "1711111111")
	headers.Set("X-Lark-Request-Nonce", "nonce")
	signature := sha256.Sum256(append([]byte("1711111111nonce"+keys.EncryptionKey), body...))
	headers.Set("X-Lark-Signature", hex.EncodeToString(signature[:]))
	return headers, body
}

func TestFeishuEventCutover(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	provider := &sampleDirectory{}
	apps, err := NewFeishuApplications(store, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	app := sampleFeishuSource(t, apps, org, "cli_events")
	sampleBindings(t, store, org.ID, app.ID, "feishu", 2)
	m, f := administratorMember(t, store, org.ID, 90)
	actor := administratorActor(t, store, m, f).Principal()
	service := NewManagementService(store, nil, apps, time.Hour)
	issuer := directoryIdentityStore(t, store)
	apps, err = NewFeishuApplications(issuer, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	keys := DirectoryCallbackInput{ExpectedRevision: new(int64(0)), Token: rand.Text(), EncryptionKey: rand.Text()}
	save := func(enabled bool, secret *DirectoryCallbackInput, want error) {
		t.Helper()
		input := ProviderInput{DisplayName: app.DisplayName, TenantID: app.TenantID, ClientID: app.ClientID, Enabled: &app.Enabled, ExpectedRevision: app.Revision, DirectoryEventsEnabled: &enabled, DirectoryCallback: secret}
		got, err := service.ConfigureProvider(ctx, actor, org.ID, "feishu", app.ID, input)
		if !errors.Is(err, want) || err == nil && (got.Revision != app.Revision || got.DirectoryEventsEnabled != enabled) {
			t.Fatal("event edit", err)
		}
	}
	accept := func(receiver *FeishuApplications, h http.Header, b []byte, ok bool) []byte {
		t.Helper()
		start := time.Now()
		reply, err := receiver.ReceiveCallback(ctx, app.ID, h, b)
		if ok != (err == nil) || ok != (len(reply) > 0) || time.Since(start) >= 3*time.Second {
			t.Fatal("receipt", ok, err)
		}
		return reply
	}
	challenge, wire := feishuRequest(t, keys, fmt.Sprintf(`{"type":"url_verification","challenge":"response","token":%q}`, keys.Token))
	challenge.Del("X-Lark-Signature")
	apps.Webhook = true
	save(false, &keys, nil)
	accept(apps, challenge, wire, false)
	save(true, nil, nil)
	if string(accept(apps, challenge, wire, true)) != `{"challenge":"response"}` {
		t.Fatal("challenge")
	}
	save(true, &keys, ErrConflict)
	keys = DirectoryCallbackInput{ExpectedRevision: new(int64(1)), Token: rand.Text(), EncryptionKey: rand.Text()}
	save(true, &keys, nil)
	accept(apps, challenge, wire, false)
	entries, err := store.ManagementEvents(ctx, org.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	log, _ := json.Marshal(entries)
	if bytes.Contains(log, []byte(keys.Token)) || bytes.Contains(log, []byte(keys.EncryptionKey)) || bytes.Count(log, []byte(`"directoryCallbackUpdated":true`)) != 2 {
		t.Fatal("audit")
	}
	var encrypted []byte
	if err := store.pool.QueryRow(ctx, "SELECT callback_ciphertext FROM feishu_applications WHERE provider_id=$1", app.ID).Scan(&encrypted); err != nil || len(encrypted) == 0 || bytes.Contains(encrypted, []byte(keys.Token)) {
		t.Fatal("secret storage", err)
	}
	at := time.Now().UnixMilli() + 10
	notice := func(id, employee, client, tenant, token string) (http.Header, []byte) {
		return feishuRequest(t, keys, fmt.Sprintf(`{"schema":"2.0","header":{"app_id":%q,"tenant_key":%q,"token":%q,"event_id":%q,"event_type":"contact.user.deleted_v3","create_time":"%d"},"event":{"object":{"open_id":%q}}}`, client, tenant, token, id, at, employee))
	}
	for _, values := range [][3]string{{"cli_other", app.TenantID, keys.Token}, {app.ClientID, "other", keys.Token}, {app.ClientID, app.TenantID, "wrong"}} {
		h, b := notice("leave", "sample-1", values[0], values[1], values[2])
		accept(apps, h, b, false)
	}
	event := func(id, employee string) (http.Header, []byte) {
		return notice(id, employee, app.ClientID, app.TenantID, keys.Token)
	}
	h, b := event("leave", "sample-1")
	accept(apps, nil, b, false)
	accept(apps, h, append(bytes.Clone(b), ' '), false)
	apps.Webhook = false
	accept(apps, h, b, false)
	apps.Webhook = true
	exec := func(sql string) {
		t.Helper()
		if _, err := store.pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	check := func(receipts, leaves, blocks int) {
		t.Helper()
		var count, departed, blocked, total int
		if err := store.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM feishu_events),count(*) FILTER(WHERE b.employment_departed),count(*) FILTER(WHERE m.external_departure),count(*)
 FROM member_auth_factor_bindings b JOIN members m ON m.id=b.member_id WHERE b.provider_id=$1`, app.ID).Scan(&count, &departed, &blocked, &total); err != nil || count != receipts || departed != leaves || blocked != blocks || total != 2 || provider.lookups.Load() != 0 {
			t.Fatal("unexpected effect", count, departed, blocked, total, err)
		}
	}
	exec("ALTER TABLE feishu_memberships ADD CONSTRAINT reject_event CHECK(event_revision=0)")
	accept(apps, h, b, false)
	check(0, 0, 0)
	exec("ALTER TABLE feishu_memberships DROP CONSTRAINT reject_event")
	start := time.Now()
	accept(apps, h, b, true)
	t.Log("HTTPS callback processing", time.Since(start))
	check(1, 1, 1)
	replica, err := NewFeishuApplications(issuer, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	replica.Webhook = true
	accept(replica, h, b, true)
	h, b = event("leave", "sample-2")
	accept(replica, h, b, false)
	check(1, 1, 1)
	h, b = event("secondary", "sample-2")
	accept(replica, h, b, true)
	check(2, 2, 1)
	h, b = event("unbound", "unknown")
	accept(replica, h, b, true)
	check(3, 2, 1)
	save(false, nil, nil)
	accept(replica, h, b, false)
}

func TestFeishuEventRecovery(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	p := &sampleDirectory{}
	apps, err := NewFeishuApplications(store, key, p)
	if err != nil {
		t.Fatal(err)
	}
	app := sampleFeishuSource(t, apps, org, "cli_recovery")
	sampleBindings(t, store, org.ID, app.ID, "feishu", 1)
	if _, err := store.pool.Exec(ctx, "UPDATE feishu_applications SET events_enabled=true,auto_reactivate_members=true WHERE provider_id=$1", app.ID); err != nil {
		t.Fatal(err)
	}
	source, err := readEventSource(store.pool.QueryRow(ctx, feishuEventSources))
	if err != nil {
		t.Fatal(err)
	}
	var binding string
	if err := store.pool.QueryRow(ctx, "SELECT id::text FROM member_auth_factor_bindings WHERE provider_id=$1", app.ID).Scan(&binding); err != nil {
		t.Fatal(err)
	}
	state := func(departed bool, pending string) feishuMembershipSnapshot {
		t.Helper()
		s, err := readFeishuMembership(ctx, store.pool, binding, false)
		if err != nil || s.departed != departed || s.pending != pending {
			t.Fatal("state", s.departed, s.pending, err)
		}
		return s
	}
	at := time.Now().UnixMilli() + 1
	send := func(kind string, offset int64) {
		t.Helper()
		if err := apps.acceptEvent(ctx, source, feishu.Event{ID: rand.Text(), Kind: "contact.user." + kind + "_v3", OpenID: "sample-1", CreatedMS: at + offset}); err != nil {
			t.Fatal(err)
		}
	}
	stale := state(false, "")
	send("deleted", 0)
	state(true, "")
	if _, _, err := apps.observeMembership(ctx, stale); !errors.Is(err, ErrConflict) {
		t.Fatal("stale observation", err)
	}
	if r, err := apps.ReconcileMemberships(ctx); err != nil || r.Checked != 0 {
		t.Fatal("polled departure", err)
	}
	send("created", -1)
	state(true, "")
	send("created", 1)
	send("updated", 2)
	state(true, "verify")
	again, err := NewFeishuApplications(store, key, p)
	if err != nil {
		t.Fatal(err)
	}
	verify := func() {
		t.Helper()
		var totals SynchronizationReport
		if _, err := again.checkOldestMemberships(ctx, &totals, nil, true); err != nil || totals.Checked != 1 {
			t.Fatal(totals, err)
		}
	}
	before := p.lookups.Load()
	verify()
	if p.lookups.Load() != before+1 {
		t.Fatal("changes were not coalesced")
	}
	state(false, "")
	send("deleted", -10)
	state(false, "departure")
	verify()
	state(false, "")
	p.onLookup = func(context.Context) error { return feishu.ErrMembershipUnknown }
	send("updated", 3)
	beforeFailed := state(false, "verify")
	verify()
	if state(false, "verify").employmentRevision != beforeFailed.employmentRevision {
		t.Fatal("extended stale evidence")
	}
	send("deleted", -20)
	state(false, "departure")
	verify()
	state(true, "")
}

func TestFeishuSourceCutover(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	p := &sampleDirectory{}
	apps, err := NewFeishuApplications(store, key, p)
	if err != nil {
		t.Fatal(err)
	}
	source := sampleFeishuSource(t, apps, org, "cli_selected")
	sampleBindings(t, store, org.ID, source.ID, "feishu", 105)
	other, _ := organizationAndMember(t, store)
	second := sampleFeishuSource(t, apps, other, "cli_other")
	sampleBindings(t, store, other.ID, second.ID, "feishu", 3)
	if _, err := apps.ReconcileSource(ctx, other.ID, source.ID); err == nil {
		t.Fatal("wrong organization")
	}
	if r, err := apps.ReconcileSource(ctx, org.ID, source.ID); err != nil || r.Present != 105 || p.lookups.Load() != 105 {
		t.Fatal(r, err)
	}
	p.onLookup = func(context.Context) error { return feishu.ErrMembershipUnknown }
	if r, err := apps.ReconcileSource(ctx, org.ID, source.ID); !errors.Is(err, ErrFeishuReconciliationIncomplete) || r.Unknown != 105 {
		t.Fatal(r, err)
	}
}

type feishuStreamFixture struct {
	sampleDirectory
	sessions chan feishu.EventHandler
}

func (f *feishuStreamFixture) Stream(ctx context.Context, app, secret, tenant string, connected func(), handle feishu.EventHandler) error {
	connected()
	select {
	case f.sessions <- handle:
	case <-ctx.Done():
		return ctx.Err()
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestFeishuEventOwnership(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	provider := &feishuStreamFixture{sessions: make(chan feishu.EventHandler, 4)}
	apps, err := NewFeishuApplications(store, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	source := sampleFeishuSource(t, apps, org, "cli_stream")
	sampleBindings(t, store, org.ID, source.ID, "feishu", 1)
	if _, err := store.pool.Exec(ctx, "UPDATE feishu_applications SET events_enabled=true WHERE provider_id=$1", source.ID); err != nil {
		t.Fatal(err)
	}
	start := func(webhook bool) func() {
		worker := *apps
		worker.Webhook = webhook
		work, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			worker.runSynchronization(work, synchronizationTiming{time.Hour, 20 * time.Millisecond, 30 * time.Millisecond}, nil)
		}()
		closeWorker := func() { cancel(); waitWorker(t, done) }
		t.Cleanup(closeWorker)
		return closeWorker
	}
	next := func() feishu.EventHandler {
		t.Helper()
		select {
		case handle := <-provider.sessions:
			return handle
		case <-time.After(5 * time.Second):
			t.Fatal("missing connection")
			return nil
		}
	}
	first := start(false)
	handle := next()
	eventuallyStream(t, func() bool { return provider.lookups.Load() > 0 })
	second := start(false)
	select {
	case <-provider.sessions:
		t.Fatal("two owners")
	case <-time.After(150 * time.Millisecond):
	}
	notice := feishu.Event{ID: "employee-left", Kind: "contact.user.deleted_v3", OpenID: "sample-1", CreatedMS: time.Now().UnixMilli() + 1}
	before := time.Now()
	if err := handle(ctx, notice); err != nil || time.Since(before) >= 3*time.Second {
		t.Fatal("stream commit", err)
	}
	t.Log("WebSocket event processing", time.Since(before))
	var blocked bool
	if err := store.pool.QueryRow(ctx, `SELECT m.external_departure FROM members m JOIN member_auth_factor_bindings b ON b.member_id=m.id WHERE b.provider_id=$1`, source.ID).Scan(&blocked); err != nil || !blocked {
		t.Fatal("acknowledged before blocking", err)
	}
	first()
	previous := provider.lookups.Load()
	if err := next()(ctx, notice); err != nil {
		t.Fatal("replay", err)
	}
	second()
	if previous != provider.lookups.Load() {
		t.Fatal("polled departed employee on takeover")
	}
	checked := provider.applications.Load()
	webhook := start(true)
	eventuallyStream(t, func() bool { return provider.applications.Load() > checked })
	webhook()
	if len(provider.sessions) != 0 {
		t.Fatal("webhook mode opened a socket")
	}
}
