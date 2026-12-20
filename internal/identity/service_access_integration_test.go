//go:build integration

package identity

import (
	"errors"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestServiceTrustParallelWithdrawal(t *testing.T) {
	ctx, store := t.Context(), testStore(t)
	org, _ := organizationAndMember(t, store)
	admin := groupAdmin(t, store, org.ID, 75)
	client, secret := directoryRegistration(t, store, org.ID)
	issuer, management := store, store
	if identityURL, managementURL := testdb.RuntimeRoles(t, store.pool.Config().ConnString(), store.pool); identityURL != "" {
		var err error
		issuer, err = Open(ctx, identityURL)
		if err != nil {
			t.Fatal(err)
		}
		defer issuer.Close()
		management, err = Open(ctx, managementURL)
		if err != nil {
			t.Fatal(err)
		}
		defer management.Close()
	}
	s := NewManagementService(management, nil, nil, 0)
	subject, err := s.SetApplicationAdministrator(ctx, admin, org.ID, client, true)
	if err != nil {
		t.Fatal(err)
	}
	const token = "11111111-1111-4111-8111-111111111111"
	if err := issuer.IssueApplicationToken(ctx, subject.ID, client, ClientProof{SecretHash: secret}, token, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	account, err := s.CreateServiceAccount(ctx, admin, org.ID, "Worker", "22222222-2222-4222-8222-222222222222")
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.ServiceAccess(ctx, admin, org.ID, client, account.ID)
	if err != nil || before.ApplicationIdentityID != subject.ID || before.Enabled {
		t.Fatal("incorrect initial review", err)
	}
	enable := true
	change := ServiceAccessChange{ExpectedReview: before.Review, Enabled: &enable}
	self := admin
	self.clientID = ParseKey[OIDCApplication](client)
	if _, err := s.SetServiceAccess(ctx, self, org.ID, client, account.ID, change); !errors.Is(err, ErrForbidden) {
		t.Fatal("client approved itself", err)
	}
	// The second trust edit must lose its review even when the management
	// assignment is being withdrawn at the same time.
	start := make(chan struct{})
	done := make(chan error, 3)
	for range 2 {
		go func() {
			<-start
			_, err := s.SetServiceAccess(ctx, admin, org.ID, client, account.ID, change)
			done <- err
		}()
	}
	go func() {
		<-start
		_, err := s.SetApplicationAdministrator(ctx, admin, org.ID, client, false)
		done <- err
	}()
	close(start)
	conflicts := 0
	for range 3 {
		if err := <-done; errors.Is(err, ErrConflict) {
			conflicts++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if conflicts != 1 {
		t.Fatal("stale edit count", conflicts)
	}
	current, err := s.ServiceAccess(ctx, admin, org.ID, client, account.ID)
	if err != nil || !current.Enabled || current.Revision != 1 || current.ApplicationIdentityID != subject.ID {
		t.Fatal(current, err)
	}
	if _, _, err := issuer.VerifyApplicationToken(ctx, subject.ID, token, client); err == nil {
		t.Fatal("management token survived removal")
	}
	path := ServicePath{OrganizationID: org.ID, ClientID: client, Use: "host", BindingID: current.BindingID}
	if acting, err := ResolveServiceSubject(ctx, issuer.pool, path); err != nil || acting.ID != account.ID {
		t.Fatal(acting, err)
	}
	var recorded bool
	if err := store.pool.QueryRow(ctx, `SELECT count(*)=1 FROM management_events WHERE action='serviceAccount.trust'
 AND changes->>'applicationIdentityId'=$1 AND changes->>'serviceAccountId'=$2
 AND snapshot->>'targetName'='Worker' AND actor=$3`, subject.ID, account.ID, admin.memberID.String()).Scan(&recorded); err != nil || !recorded {
		t.Fatal("trust actor", err)
	}
}
