//go:build integration

package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestServiceKeyRecovery(t *testing.T) {
	ctx, store := t.Context(), testStore(t)
	org, _ := organizationAndMember(t, store)
	admin := groupAdmin(t, store, org.ID, 75)
	client, _ := directoryRegistration(t, store, org.ID)
	s := NewManagementService(store, nil, nil, 0)
	before, err := s.ServiceKeys(ctx, admin, org.ID, client, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	change := &ServiceKeyChange{Operation: "register", ExpectedReview: before.Review, PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	after, err := s.ServiceKeys(ctx, admin, org.ID, client, "", change)
	if err != nil || len(after.Keys) != 1 {
		t.Fatal("registration", err)
	}
	id := after.Keys[0].ID
	expire := time.Now().Add(2 * time.Minute)
	if err := store.ConsumeAssertion(ctx, client, id, "first", expire); err != nil {
		t.Fatal(err)
	}
	backup := recoveryTool(t, recoveryConnection(t, store.pool.Config().ConnString()), nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	dsn := testdb.Create(t)
	recoveryTool(t, recoveryConnection(t, dsn), backup, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	restored, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	public, kind, err := restored.ServiceAssertionKey(ctx, client, id)
	if err != nil || kind != "oidcApplication" || !bytes.Equal(der, public) {
		t.Fatal("restored key mismatch", err)
	}
	if err := restored.ConsumeAssertion(ctx, client, id, "first", expire); !errors.Is(err, ErrIneligible) {
		t.Fatal("replay after restore", err)
	}
	if err := restored.ConsumeAssertion(ctx, client, id, "second", expire); err != nil {
		t.Fatal(err)
	}
}
