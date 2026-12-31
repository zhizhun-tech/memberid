//go:build integration

package identity

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

// Produce application-subscription requests independently of the receiver.
func callbackRequest(t *testing.T, app DingTalkApplication, keys DirectoryCallbackInput, payload string) (url.Values, []byte) {
	t.Helper()
	secret, err := base64.StdEncoding.DecodeString(keys.EncryptionKey + "=")
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(secret)
	if err != nil {
		t.Fatal(err)
	}
	var message bytes.Buffer
	message.WriteString("synthetic-prefix")
	if err := binary.Write(&message, binary.BigEndian, uint32(len(payload))); err != nil {
		t.Fatal(err)
	}
	message.WriteString(payload)
	message.WriteString(app.ClientID)
	pad := 32 - message.Len()%32
	message.Write(bytes.Repeat([]byte{byte(pad)}, pad))
	data := message.Bytes()
	cipher.NewCBCEncrypter(block, secret[:16]).CryptBlocks(data, data)
	encoded := base64.StdEncoding.EncodeToString(data)
	nonce := rand.Text()
	fields := []string{encoded, nonce, keys.Token, "1234567890"}
	slices.Sort(fields)
	digest := sha1.Sum([]byte(strings.Join(fields, "")))
	body, _ := json.Marshal(map[string]string{"encrypt": encoded})
	return url.Values{"signature": {hex.EncodeToString(digest[:])}, "nonce": {nonce}, "timestamp": {"1234567890"}}, body
}

func TestDirectoryCallbackCutover(t *testing.T) {
	store, apps, dir, verifier, app, member := reconciliationFixture(t)
	ctx := t.Context()
	api := NewManagementService(store, apps, nil, 90*24*time.Hour)
	actor, factor := administratorMember(t, store, app.OrganizationID, 71)
	principal := administratorActor(t, store, actor, factor).Principal()
	input := ProviderInput{DisplayName: app.DisplayName, TenantID: app.CorpID, ClientID: app.ClientID, Enabled: new(true), ExpectedRevision: app.Revision}
	save := func(credentials DirectoryCallbackInput, want error) {
		t.Helper()
		input.DirectoryCallback = &credentials
		updated, err := api.ConfigureProvider(ctx, principal, app.OrganizationID, "dingtalk", app.ProviderID, input)
		if !errors.Is(err, want) || err == nil && updated.Revision != app.Revision {
			t.Fatal("callback save affected login", err)
		}
	}
	keys := DirectoryCallbackInput{ExpectedRevision: new(int64(0)), Token: rand.Text(), EncryptionKey: strings.Repeat(rand.Text(), 2)[:43]}
	challenge, wire := callbackRequest(t, app, keys, `{"EventType":"check_url"}`)
	challenge.Set("msg_signature", challenge.Get("signature"))
	proof := verifiedLogin(t, verifier, app)
	save(keys, nil)
	if _, err := admitLogin(ctx, verifier, proof); err != nil {
		t.Fatal("pending sign-in interrupted", err)
	}
	if _, err := dir.ReceiveCallback(ctx, app.ProviderID, challenge, wire); err == nil {
		t.Fatal("webhook active in Stream mode")
	}
	dir.Webhook = true
	accept := func(receiver *DingTalkDirectory, query url.Values, body []byte, ok bool) {
		t.Helper()
		reply, err := receiver.ReceiveCallback(ctx, app.ProviderID, query, body)
		if (err == nil) != ok || (len(reply) > 0) != ok || bytes.Contains(reply, []byte("success")) {
			t.Fatal("callback result", ok, err)
		}
	}
	accept(dir, challenge, wire, true)
	badEvent, badBody := callbackRequest(t, app, keys, `{"EventType":"user_modify_org","userId":["private-user"]}`)
	if reply, err := dir.ReceiveCallback(ctx, app.ProviderID, badEvent, badBody); len(reply) != 0 || !errors.Is(err, ErrInvalid) || dingtalk.CallbackFailureReason(err) != "invalid_CorpId_EventTime_eventId" {
		t.Fatal("expected a categorized rejection without acknowledgement")
	}
	invalid := keys
	invalid.EncryptionKey = "invalid"
	invalid.ExpectedRevision = new(int64(1))
	save(invalid, ErrInvalid)
	accept(dir, challenge, wire, true)
	newKeys := DirectoryCallbackInput{ExpectedRevision: new(int64(1)), Token: rand.Text(), EncryptionKey: strings.Repeat(rand.Text(), 2)[:43]}
	save(newKeys, nil)
	accept(dir, challenge, wire, false)
	save(newKeys, ErrConflict)
	newChallenge, newWire := callbackRequest(t, app, newKeys, `{"EventType":"check_url"}`)
	accept(dir, newChallenge, newWire, true)
	bad := newChallenge.Encode()
	altered, _ := url.ParseQuery(bad)
	altered.Set("nonce", "different")
	accept(dir, altered, newWire, false)
	count := func(want int) {
		t.Helper()
		var got int
		if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM dingtalk_events").Scan(&got); err != nil || got != want {
			t.Fatal("receipt count", got, err)
		}
	}
	count(0)
	events, err := store.ManagementEvents(ctx, app.OrganizationID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	logs, _ := json.Marshal(events)
	if bytes.Contains(logs, []byte(newKeys.Token)) || bytes.Contains(logs, []byte(newKeys.EncryptionKey)) || bytes.Count(logs, []byte(`"directoryCallbackUpdated":true`)) != 2 {
		t.Fatal("callback audit")
	}
	var encrypted []byte
	if err := store.pool.QueryRow(ctx, "SELECT callback_ciphertext FROM dingtalk_applications WHERE provider_id=$1", app.ProviderID).Scan(&encrypted); err != nil || len(encrypted) == 0 || bytes.Contains(encrypted, []byte(newKeys.EncryptionKey)) || bytes.Contains(encrypted, []byte(newKeys.Token)) {
		t.Fatal("credential storage")
	}
	born := time.Now().UnixMilli()
	notice := func(kind, event string, at int64) (url.Values, []byte) {
		return callbackRequest(t, app, newKeys, fmt.Sprintf(`{"EventType":%q,"eventId":%q,"CorpId":%q,"userId":["example-employee"],"EventTime":%d}`, kind, event, app.CorpID, at))
	}
	snapshot := func() directorySnapshot {
		t.Helper()
		s, err := readDirectorySnapshot(ctx, store.pool, app.OrganizationID, member.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	leave, body := notice("user_leave_org", "leave", born)
	before := snapshot()
	// Force failure after inserting the receipt, then restore and redeliver.
	if _, err := store.pool.Exec(ctx, "ALTER TABLE dingtalk_identities ADD CONSTRAINT reject_notice CHECK (last_event_time=0)"); err != nil {
		t.Fatal(err)
	}
	accept(dir, leave, body, false)
	count(0)
	if snapshot() != before {
		t.Fatal("failed commit affected employment")
	}
	if _, err := store.pool.Exec(ctx, "ALTER TABLE dingtalk_identities DROP CONSTRAINT reject_notice"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	accept(dir, leave, body, true)
	t.Logf("HTTP payload processing through encrypted acknowledgement %v", time.Since(start))
	blocked := snapshot()
	if !blocked.departed || !blocked.externalDeparture || blocked.pending {
		t.Fatal("ack before departure")
	}
	// Discard the first success. A different replica handles redelivery.
	replica, _ := NewDingTalkDirectory(apps, dir.provider)
	replica.Webhook = true
	accept(replica, leave, body, true)
	retry, retryBody := callbackRequest(t, app, newKeys, fmt.Sprintf(`{"EventType":"user_leave_org","eventId":"leave","CorpId":%q,"userId":["example-employee"],"timeStamp":"%d"}`, app.CorpID, born))
	accept(replica, retry, retryBody, true)
	conflict, badBody := notice("user_modify_org", "leave", born+1)
	accept(replica, conflict, badBody, false)
	if snapshot() != blocked {
		t.Fatal("duplicate or conflict reapplied")
	}
	count(1)
	for i, kind := range []string{"user_add_org", "user_modify_org"} {
		q, b := callbackRequest(t, app, newKeys, fmt.Sprintf(`{"EventType":%q,"eventId":%q,"CorpId":%q,"userId":["example-employee"],"timeStamp":"%d"}`, kind, kind, app.CorpID, born+int64(i)+1))
		accept(replica, q, b, true)
		if s := snapshot(); !s.pending || !s.departed || !s.externalDeparture {
			t.Fatal("missing durable check or unverified return")
		}
	}
	count(3)
	// A failed lookup survives restart and cannot restore access.
	replica.provider = directoryDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
		return dingtalk.Member{}, dingtalk.ErrTransport
	})
	if err := replica.checkPending(ctx, nil); err != nil || !snapshot().pending || !snapshot().departed {
		t.Fatal("lost target after failure", err)
	}
	if _, err := store.pool.Exec(ctx, "UPDATE dingtalk_applications SET auto_reactivate_members=true WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	if err := dir.checkPending(ctx, nil); err != nil {
		t.Fatal(err)
	}
	returned := snapshot()
	if returned.departed || returned.externalDeparture || returned.pending {
		t.Fatal("pending verification did not recover")
	}
	dir.Webhook = false
	if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, "stream-replay", "user_leave_org", born)); err != nil || snapshot() != returned {
		t.Fatal("rollback repeated old leave", err)
	}
	// A secondary event must not change the Member's independent block.
	if _, err := store.pool.Exec(ctx, "UPDATE members SET authority_kind='local',authority_binding_id=NULL,eligibility_revision=eligibility_revision+1 WHERE id=$1", member.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetManualBlock(ctx, OperatorPrincipal(), app.OrganizationID, member.ID, true); err != nil {
		t.Fatal(err)
	}
	secondary, secondaryBody := notice("user_leave_org", "secondary", time.Now().UnixMilli()+10)
	accept(replica, secondary, secondaryBody, true)
	if s := snapshot(); !s.departed || s.externalDeparture || !s.manualBlocked {
		t.Fatal("secondary callback changed unrelated policy")
	}
	if _, err := store.pool.Exec(ctx, "UPDATE dingtalk_applications SET enabled=false WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	accept(replica, newChallenge, newWire, false)
}

func TestWebhookLeaderRecoversPendingWithoutStream(t *testing.T) {
	store, _, dir, _, app, m := reconciliationFixture(t)
	fake := &fakeStreamProvider{DingTalkDirectoryProvider: dir.provider, calls: make(chan streamInvocation, 1)}
	dir.provider = fake
	dir.Webhook = true
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		dir.runSynchronization(ctx, synchronizationTiming{time.Hour, 20 * time.Millisecond, 30 * time.Millisecond}, nil)
	}()
	t.Cleanup(func() { cancel(); waitWorker(t, done) })
	revision := func() int64 {
		s, err := readDirectorySnapshot(ctx, store.pool, app.OrganizationID, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s.employmentRevision
	}
	eventuallyStream(t, func() bool { return revision() > 1 })
	previous := revision()
	if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, "check", "user_modify_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	eventuallyStream(t, func() bool { return revision() > previous })
	if len(fake.calls) != 0 {
		t.Fatal("Stream started in webhook mode")
	}
}
