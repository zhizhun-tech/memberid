//go:build integration

package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestInstallationEnrollmentRecovery(t *testing.T) {
	ctx, store := t.Context(), testStore(t)
	org, _ := organizationAndMember(t, store)
	admin := groupAdmin(t, store, org.ID, 75)
	s := NewManagementService(store, nil, nil, 0)
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	prepare := ServiceEnrollmentChange{Operation: "prepare", DisplayName: "Scanner", PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}))}
	invite := func(request string) (ServiceEnrollment, ServiceEnrollmentChange) {
		t.Helper()
		r, err := s.ServiceEnrollment(ctx, admin, org.ID, request, &prepare)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(r.Challenge))
		signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return r, ServiceEnrollmentChange{Operation: "activate", ExpectedReview: r.Review, Fingerprint: r.Fingerprint, Proof: base64.RawURLEncoding.EncodeToString(signature)}
	}
	expired, old := invite("11111111-1111-4111-8111-111111111111")
	if _, err := store.pool.Exec(ctx, "UPDATE service_enrollments SET expires_at=now()-interval '1 minute' WHERE request_id=$1", expired.RequestID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ServiceEnrollment(ctx, admin, org.ID, expired.RequestID, &old); !errors.Is(err, ErrConflict) {
		t.Fatal("expired activation", err)
	}
	if r, err := s.ServiceEnrollment(ctx, admin, org.ID, expired.RequestID, nil); err != nil || r.Status != "expired" || r.Challenge != "" {
		t.Fatal("expiration", err)
	}
	pending, proof := invite("22222222-2222-4222-8222-222222222222")
	active, err := s.ServiceEnrollment(ctx, admin, org.ID, pending.RequestID, &proof)
	if err != nil {
		t.Fatal(err)
	}
	events, err := store.ManagementEvents(ctx, org.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range events {
		if !strings.HasPrefix(e.Action, "serviceEnrollment.") {
			continue
		}
		data, err := json.Marshal(e)
		if err != nil || strings.Contains(string(data), pending.Challenge) || strings.Contains(string(data), proof.Proof) || strings.Contains(string(data), "PUBLIC KEY") ||
			e.Snapshot.TargetName != "Scanner" || e.Actor != admin.memberID.String() {
			t.Fatal("incorrect installation evidence", err)
		}
		count++
	}
	if count != 3 {
		t.Fatal("enrollment events", count)
	}
	backup := recoveryTool(t, recoveryConnection(t, store.pool.Config().ConnString()), nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	dsn := testdb.Create(t)
	recoveryTool(t, recoveryConnection(t, dsn), backup, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	restored, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	recovered := NewManagementService(restored, nil, nil, 0)
	receipt, err := recovered.ServiceEnrollment(ctx, admin, org.ID, pending.RequestID, nil)
	if err != nil || receipt.ClientID != active.ClientID || receipt.KeyID != active.KeyID || receipt.ServiceAccountID != active.ServiceAccountID || receipt.Status != "activated" || receipt.Challenge != "" {
		t.Fatal("activation receipt", err)
	}
	if _, err := recovered.ServiceEnrollment(ctx, admin, org.ID, pending.RequestID, &proof); !errors.Is(err, ErrConflict) {
		t.Fatal("replayed after restore", err)
	}
	var correct bool
	if err := restored.pool.QueryRow(ctx, `SELECT challenge_digest IS NULL AND (SELECT count(*) FROM service_accounts)=1
 AND (SELECT count(*) FROM service_keys)=1 FROM service_enrollments WHERE request_id=$1`, pending.RequestID).Scan(&correct); err != nil || !correct {
		t.Fatal("enrollment recovery", err)
	}
}
