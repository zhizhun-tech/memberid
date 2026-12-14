//go:build integration

package identity

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPasswordAttemptWindowTransition(t *testing.T) {
	store := testStore(t)
	ctx := t.Context()
	org, member := organizationAndMember(t, store)
	other, _ := organizationAndMember(t, store)
	setPassword := func() {
		t.Helper()
		if _, err := store.SetMemberPassword(ctx, OperatorPrincipal(), org.ID, member.ID, "Casey"); err != nil {
			t.Fatal(err)
		}
	}
	setPassword()
	id := ParseKey[Organization](org.ID)
	old := sha256.Sum256([]byte(ResourceUUID(id.value.Bytes).encodeV1(OrganizationKind) + "\x00casey"))
	expires := time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond)
	seed := func(attempts int) {
		t.Helper()
		if _, err := store.pool.Exec(ctx, "INSERT INTO password_attempt_windows(account_hash,attempts,expires_at) VALUES ($1,$2,$3)", old[:], attempts, expires); err != nil {
			t.Fatal(err)
		}
	}
	seed(9)
	results := make(chan error, 6)
	for range cap(results) {
		go func() { results <- store.VerifyPasswordAndApply(ctx, org.ID, "CaSeY", "wrong", nil) }()
	}
	admitted := 0
	for range cap(results) {
		err := <-results
		if errors.Is(err, ErrPasswordCredential) {
			admitted++
		} else if !errors.Is(err, ErrRateLimited) {
			t.Fatal(err)
		}
	}
	if admitted != 1 {
		t.Fatal("expected one remaining attempt", admitted)
	}
	current := sha256.Sum256([]byte("password-attempt-v2\x00" + id.canonicalUUID() + "\x00casey"))
	var moved bool
	if err := store.pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(account_hash=$1 AND attempts=10 AND expires_at=$2)
		FROM password_attempt_windows WHERE account_hash IN ($1,$3)`, current[:], expires, old[:]).Scan(&moved); err != nil || !moved {
		t.Fatal("window was split, extended or left on the old key", err)
	}
	if err := store.VerifyPasswordAndApply(ctx, other.ID, "casey", "wrong", nil); !errors.Is(err, ErrPasswordCredential) {
		t.Fatal("another organization shared the limit", err)
	}
	setPassword()
	seed(10)
	setPassword()
	if err := store.VerifyPasswordAndApply(ctx, org.ID, "casey", "wrong", nil); !errors.Is(err, ErrPasswordCredential) {
		t.Fatal("password reset did not clear the limit", err)
	}
	setPassword()
	expires = time.Now().Add(-time.Minute)
	seed(10)
	if err := store.VerifyPasswordAndApply(ctx, org.ID, "casey", "wrong", nil); !errors.Is(err, ErrPasswordCredential) {
		t.Fatal("expired legacy window blocked an attempt", err)
	}
}

func TestPasswordUsernameCaseSharesReservationAndAttemptLimit(t *testing.T) {
	store := testStore(t)
	ctx := t.Context()
	op := OperatorPrincipal()
	org, first := organizationAndMember(t, store)
	second, err := store.CreateMember(ctx, op, org.ID, "Second member")
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for id, name := range map[string]string{first.ID: "Casey", second.ID: "CASEY"} {
		go func() {
			_, err := store.SetMemberPassword(ctx, op, org.ID, id, name)
			results <- err
		}()
	}
	a, b := <-results, <-results
	if !(a == nil && errors.Is(b, ErrConflict) || b == nil && errors.Is(a, ErrConflict)) {
		t.Fatalf("concurrent case variants returned %v, %v", a, b)
	}
	for i := 0; i < 10; i++ {
		if err := store.VerifyPasswordAndApply(ctx, org.ID, "casey", "incorrect", nil); !errors.Is(err, ErrPasswordCredential) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	if err := store.VerifyPasswordAndApply(ctx, org.ID, "CaSeY", "incorrect", nil); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("mixed-case attempt after limit: %v", err)
	}
}

func TestAdminMemberLoginNameLifecycle(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	org, first := organizationAndMember(t, s)
	admin, factor := administratorMember(t, s, org.ID, 8)
	actor := administratorActor(t, s, admin, factor).Principal()
	platformMember, platformFactor := administratorMember(t, s, s.SystemOrganizationID(), 9)
	platform := administratorActor(t, s, platformMember, platformFactor).Principal()
	service := NewManagementService(s, nil, nil, 0)
	if org.AllowSelfServiceUsername {
		t.Fatal("new organization allowed self-service")
	}
	for _, change := range []struct{ old, next string }{{"", "platform-admin"}, {"platform-admin", "renamed-admin"}} {
		if err := service.ChangeMemberLoginName(ctx, platform, s.SystemOrganizationID(), platformMember.ID, change.old, change.next); err != nil {
			t.Fatal(err)
		}
	}
	if err := service.ChangeMemberLoginName(ctx, platform, s.SystemOrganizationID(), s.rootMemberID, RootUsername, "renamed-root"); !errors.Is(err, ErrForbidden) {
		t.Fatal("root renamed", err)
	}
	set := func(id, old, name string) error {
		return service.ChangeMemberLoginName(ctx, actor, org.ID, id, old, name)
	}
	results := make(chan error, 2)
	for _, name := range []string{"Casey", "CASEY"} {
		go func() { results <- set(first.ID, "", name) }()
	}
	a, b := <-results, <-results
	if !(a == nil && errors.Is(b, ErrConflict) || b == nil && errors.Is(a, ErrConflict)) {
		t.Fatal("first assignment race", a, b)
	}
	if enabled, err := s.HasPasswordCredentials(ctx, org.ID); err != nil || enabled {
		t.Fatal("name alone enabled password entry", err)
	}
	if err := s.SetAdministrator(ctx, OperatorPrincipal(), org.ID, first.ID, true); !errors.Is(err, ErrIneligible) {
		t.Fatal("name-only member was eligible for promotion", err)
	}
	name := "casey"
	if _, err := service.GenerateMemberPassword(ctx, actor, org.ID, first.ID, &name); !errors.Is(err, ErrForbidden) {
		t.Fatal("local administrator issued a password", err)
	}
	wrong := "another"
	if _, err := service.GenerateMemberPassword(ctx, platform, org.ID, first.ID, &wrong); !errors.Is(err, ErrConflict) {
		t.Fatal("provisioning replaced a name", err)
	}
	initial, err := service.GenerateMemberPassword(ctx, platform, org.ID, first.ID, &name)
	if err != nil {
		t.Fatal(err)
	}
	results = make(chan error, 2)
	for _, next := range []string{"north", "south"} {
		go func() { results <- set(first.ID, "casey", next) }()
	}
	a, b = <-results, <-results
	if !(a == nil && errors.Is(b, ErrConflict) || b == nil && errors.Is(a, ErrConflict)) {
		t.Fatal("rename race", a, b)
	}
	detail, err := service.Member(ctx, actor, org.ID, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := set(admin.ID, "", "casey"); err != nil {
		t.Fatal(err)
	}
	if err := set(first.ID, detail.LoginUsername, "casey"); !errors.Is(err, ErrPasswordUsernameTaken) {
		t.Fatal("occupied name", err)
	}
	newPassword, err := s.SetMemberPassword(ctx, OperatorPrincipal(), org.ID, admin.ID, "CASEY")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyPasswordAndApply(ctx, org.ID, "casey", initial.Password, nil); !errors.Is(err, ErrPasswordCredential) {
		t.Fatal("old password followed reassigned name", err)
	}
	for _, tc := range []struct{ name, password, member string }{{"casey", newPassword, admin.ID}, {detail.LoginUsername, initial.Password, first.ID}} {
		if err := s.VerifyPasswordAndApply(ctx, org.ID, tc.name, tc.password, func(_ pgx.Tx, a MemberAdmission) error {
			if a.MemberID != tc.member {
				t.Fatal("credential changed identity")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAccountAndAdministratorFirstNameRace(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	org, _ := organizationAndMember(t, s)
	member, factor := administratorMember(t, s, org.ID, 7)
	actor := administratorActor(t, s, member, factor)
	bindings, err := s.Bindings(ctx, org.ID, member.ID)
	if err != nil || len(bindings) != 1 {
		t.Fatal(err)
	}
	var sessionID string
	err = s.pool.QueryRow(ctx, `UPDATE authentication_sessions SET verification=jsonb_build_object(
  'factor',jsonb_build_object('id',$2::text),'authenticatedAt',clock_timestamp()) WHERE id=(SELECT session_id FROM oidc_grants WHERE id=$1) RETURNING id`, actor.GrantID, factor.ID).Scan(&sessionID)
	if err != nil {
		t.Fatal(err)
	}
	account := AccountPrincipal(sessionID, member.ID, factor.ID, bindings[0].ID)
	if err := s.SetFirstAccountLoginName(ctx, account, org.ID, "direct"); !errors.Is(err, ErrForbidden) {
		t.Fatal("direct account assignment bypassed default policy", err)
	}
	if _, err := s.UpdateOrganization(ctx, OperatorPrincipal(), org.ID, OrganizationChange{AllowSelfServiceUsername: new(true)}); err != nil {
		t.Fatal(err)
	}
	service := NewManagementService(s, nil, nil, 0)
	results := make(chan error, 2)
	go func() { results <- s.SetFirstAccountLoginName(ctx, account, org.ID, "self") }()
	go func() {
		results <- service.ChangeMemberLoginName(ctx, actor.Principal(), org.ID, member.ID, "", "administrative")
	}()
	a, b := <-results, <-results
	if !(a == nil && errors.Is(b, ErrConflict) || b == nil && errors.Is(a, ErrConflict)) {
		t.Fatal("self and administrator first assignment", a, b)
	}
	if err := s.SetFirstAccountLoginName(ctx, account, org.ID, "again"); !errors.Is(err, ErrConflict) {
		t.Fatal("existing name replaced", err)
	}
	if _, err = s.pool.Exec(ctx, `UPDATE authentication_sessions SET verification=jsonb_set(verification,'{authenticatedAt}',to_jsonb(clock_timestamp()-interval '6 minutes')) WHERE id=$1`, sessionID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFirstAccountLoginName(ctx, account, org.ID, "again"); !errors.Is(err, ErrIneligible) {
		t.Fatal("stale authentication at transaction checkpoint", err)
	}
}
