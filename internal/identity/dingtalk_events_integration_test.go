//go:build integration

package identity

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

func directoryEvent(app DingTalkApplication, id, kind string, born int64) dingtalk.DirectoryEvent {
	return dingtalk.DirectoryEvent{ID: id, CorpID: app.CorpID, Type: kind, BornTime: born, UserIDs: []string{"example-employee"}}
}

func TestDirectoryEventsPersistBeforeSuccessAndPreserveBlocks(t *testing.T) {
	store, apps, directory, _, app, member := reconciliationFixture(t)
	if _, err := store.SetManualBlock(t.Context(), OperatorPrincipal(), app.OrganizationID, member.ID, true); err != nil {
		t.Fatal(err)
	}
	event := directoryEvent(app, "leave", "user_leave_org", time.Now().UnixMilli())
	event.UserIDs = []string{"example-employee", "unadmitted-employee", "example-employee"}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if err := directory.acceptDirectoryEvent(t.Context(), app, event); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	var receipts int
	var revision int64
	var blocked bool
	if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM dingtalk_events").Scan(&receipts); err != nil || receipts != 1 {
		t.Fatal("event receipt not idempotent", err)
	}
	if err := store.pool.QueryRow(t.Context(), "SELECT external_departure,eligibility_revision FROM members WHERE id=resource_uuid($1,'mbr')", member.ID).Scan(&blocked, &revision); err != nil || !blocked || revision != 2 {
		t.Fatal("departure was not atomic or was repeated", revision, err)
	}
	current, err := store.Member(t.Context(), ParseKey[Organization](app.OrganizationID), ParseKey[Member](member.ID))
	if err != nil || len(current.BlockSources) != 2 {
		t.Fatal("event erased manual policy", err)
	}
	// A new worker sees the durable receipt and must not apply the leave again.
	restarted, _ := NewDingTalkDirectory(apps, directory.provider)
	event.UserIDs = []string{"unadmitted-employee", "example-employee"}
	if err := restarted.acceptDirectoryEvent(t.Context(), app, event); err != nil {
		t.Fatal(err)
	}
	event.UserIDs = append(event.UserIDs, "unknown-employee")
	if err := restarted.acceptDirectoryEvent(t.Context(), app, event); !errors.Is(err, ErrConflict) {
		t.Fatal("conflicting event ID accepted", err)
	}
	snap, err := readDirectorySnapshot(t.Context(), store.pool, app.OrganizationID, member.ID)
	if err != nil {
		t.Fatal(err)
	}
	if e, err := store.Eligibility(t.Context(), app.OrganizationID, member.ID, snap.factorID, "dingtalk"); err != nil || e.Eligible {
		t.Fatal("DingTalk login ignored departure", err)
	}
}

func TestDelayedDingTalkDeparture(t *testing.T) {
	for _, outcome := range []string{"present", "absent", "unknown", "timeout", "different mapping"} {
		t.Run(outcome, func(t *testing.T) {
			store, _, dir, _, app, member := reconciliationFixture(t)
			ctx := t.Context()
			calls := 0
			dir.provider = directoryDingTalkFunc(func(call context.Context, _, _, _, union string) (dingtalk.Member, error) {
				calls++
				if union != "example-union" {
					t.Fatal("checked unrelated identity")
				}
				switch outcome {
				case "timeout":
					<-call.Done()
					return dingtalk.Member{}, call.Err()
				case "unknown":
					return dingtalk.Member{}, dingtalk.ErrTransport
				case "absent":
					return dingtalk.Member{}, dingtalk.ErrNotMember
				case "different mapping":
					return dingtalk.Member{UserID: "another", UnionID: union}, nil
				}
				return dingtalk.Member{UserID: "example-employee", UnionID: union}, nil
			})
			delayed := directoryEvent(app, "delayed", "user_leave_org", time.Now().Add(-time.Hour).UnixMilli())
			start := time.Now()
			for range 2 {
				if err := dir.acceptDirectoryEvent(ctx, app, delayed); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("notice and replay %s", time.Since(start))
			snap, err := readDirectorySnapshot(ctx, store.pool, app.OrganizationID, member.ID)
			if err != nil || calls != 1 || snap.departed != (outcome != "present") || snap.externalDeparture != snap.departed {
				t.Fatal("delayed notice", calls, snap.departed, err)
			}
			delayed.ID = "other-transport"
			if err := dir.acceptDirectoryEvent(ctx, app, delayed); err != nil {
				t.Fatal(err)
			}
			after, err := readDirectorySnapshot(ctx, store.pool, app.OrganizationID, member.ID)
			if err != nil || snap != after || calls != 1 {
				t.Fatal("cutover replay changed employment", err)
			}
		})
	}
}

func TestDirectoryEventOrderingAndVerifiedReturn(t *testing.T) {
	store, _, directory, _, app, member := reconciliationFixture(t)
	if _, err := store.pool.Exec(t.Context(), "UPDATE dingtalk_applications SET auto_reactivate_members=true WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	born := time.Now().Add(time.Second).UnixMilli()
	accept := func(id, kind string, at int64) {
		t.Helper()
		if err := directory.acceptDirectoryEvent(t.Context(), app, directoryEvent(app, id, kind, at)); err != nil {
			t.Fatal(err)
		}
	}
	departed := func(want bool) {
		t.Helper()
		var got bool
		if err := store.pool.QueryRow(t.Context(), "SELECT external_departure FROM members WHERE id=resource_uuid($1,'mbr')", member.ID).Scan(&got); err != nil || got != want {
			t.Fatal("incorrect departure evidence", got, want, err)
		}
	}
	accept("leave", "user_leave_org", born)
	departed(true)
	accept("return", "user_add_org", born+2)
	departed(true) // Positive events are not verified directory evidence.
	if _, err := directory.Reconcile(t.Context(), app.OrganizationID); err != nil {
		t.Fatal(err)
	}
	departed(false)
	accept("late-leave", "user_leave_org", born+1)
	accept("leave", "user_leave_org", born) // Replay after successful return.
	departed(false)
	accept("same-time-leave", "user_leave_org", born+2)
	departed(true)
	accept("same-time-add", "user_add_org", born+2)
	departed(true)
	accept("new-profile", "user_modify_org", born+3)
	departed(true)
	if _, err := directory.Reconcile(t.Context(), app.OrganizationID); err != nil {
		t.Fatal(err)
	}
	departed(false)
}

func TestDirectoryEventInvalidInputAndStaleConnectionRollback(t *testing.T) {
	for _, kind := range []string{"wrong corporation", "missing time", "future time", "empty users", "invalid user", "too many users", "unsupported type", "rotation", "disabled", "lifecycle cycle", "revoked"} {
		t.Run(kind, func(t *testing.T) {
			store, apps, directory, _, app, member := reconciliationFixture(t)
			event := directoryEvent(app, "leave", "user_leave_org", time.Now().UnixMilli())
			switch kind {
			case "wrong corporation":
				event.CorpID = "another-corp"
			case "missing time":
				event.BornTime = 0
			case "future time":
				event.BornTime = time.Now().Add(time.Hour).UnixMilli()
			case "empty users":
				event.UserIDs = nil
			case "invalid user":
				event.UserIDs = []string{"\n"}
			case "too many users":
				event.UserIDs = make([]string, 1001)
			case "unsupported type":
				event.Type = "org_remove"
			case "rotation":
				if _, err := apps.Configure(t.Context(), OperatorPrincipal(), app.OrganizationID, DingTalkApplicationInput{CorpID: app.CorpID, ClientID: app.ClientID, ClientSecret: "new-synthetic-secret", ExpectedRevision: app.Revision}); err != nil {
					t.Fatal(err)
				}
			case "disabled", "lifecycle cycle":
				disabled := "disabled"
				if _, err := store.UpdateOrganization(t.Context(), OperatorPrincipal(), app.OrganizationID, OrganizationChange{Status: &disabled}); err != nil {
					t.Fatal(err)
				}
				if kind == "lifecycle cycle" {
					enabled := "enabled"
					if _, err := store.UpdateOrganization(t.Context(), OperatorPrincipal(), app.OrganizationID, OrganizationChange{Status: &enabled}); err != nil {
						t.Fatal(err)
					}
				}
			case "revoked":
				if _, err := apps.recordAuthorization(t.Context(), app, app.organizationRevision, "revoked"); err != nil {
					t.Fatal(err)
				}
			}
			if err := directory.acceptDirectoryEvent(t.Context(), app, event); err == nil {
				t.Fatal("invalid or stale event accepted")
			}
			var count int
			var departed bool
			if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM dingtalk_events").Scan(&count); err != nil || count != 0 {
				t.Fatal("failed event left receipt", err)
			}
			if err := store.pool.QueryRow(t.Context(), "SELECT external_departure FROM members WHERE id=resource_uuid($1,'mbr')", member.ID).Scan(&departed); err != nil || departed {
				t.Fatal("failed event changed member", err)
			}
		})
	}
}

func TestDirectoryEventsFenceInFlightChecksAndAdmissions(t *testing.T) {
	for _, kind := range []string{"reconcile", "phone", "login", "first admission"} {
		t.Run(kind, func(t *testing.T) {
			store, _, directory, verifier, app, member := reconciliationFixture(t)
			event := directoryEvent(app, "leave", "user_leave_org", time.Now().UnixMilli())
			leave := func() {
				t.Helper()
				if err := directory.acceptDirectoryEvent(t.Context(), app, event); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "reconcile":
				directory.provider = directoryDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
					leave()
					return dingtalk.Member{UnionID: "example-union", UserID: "example-employee"}, nil
				})
				result, err := directory.Reconcile(t.Context(), app.OrganizationID)
				if !errors.Is(err, ErrSynchronizationIncomplete) || result.Conflicts != 1 {
					t.Fatal("lookup overwrote departure", err)
				}
			case "phone":
				phone := boundPhone(t, store, app.OrganizationID, member.ID, "+12025550103")
				if _, err := MemberEvidence(t.Context(), store.pool, phone.ID, member.ID, app.OrganizationID); err != nil {
					t.Fatal(err)
				}
				leave()
				if _, err := MemberEvidence(t.Context(), store.pool, phone.ID, member.ID, app.OrganizationID); err == nil {
					t.Fatal("phone access survived authoritative departure")
				}
			case "login", "first admission":
				if kind == "first admission" {
					event.UserIDs = []string{"new-employee"}
				}
				verifier.provider = loginDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
					leave()
					if kind == "first admission" {
						return dingtalk.Member{UnionID: "new-union", UserID: "new-employee"}, nil
					}
					return dingtalk.Member{UnionID: "example-union", UserID: "example-employee"}, nil
				})
				proof := verifiedLogin(t, verifier, app)
				if _, err := admitLogin(t.Context(), verifier, proof); !errors.Is(err, ErrConflict) {
					t.Fatal("stale admission survived departure", err)
				}
			}
		})
	}
}

func TestDingTalkLoginSurvivesUnrelatedDirectoryChanges(t *testing.T) {
	ctx := t.Context()
	store, _, directory, verifier, app, original := reconciliationFixture(t)
	other := verifiedLogin(t, verifier, app)
	other.member.UserID, other.member.UnionID = "other-employee", "other-union"
	if _, err := admitLogin(ctx, verifier, other); err != nil {
		t.Fatal(err)
	}
	directory.provider = directoryDingTalkFunc(func(_ context.Context, _, _, _, union string) (dingtalk.Member, error) {
		if union == other.member.UnionID {
			return dingtalk.Member{}, dingtalk.ErrNotMember
		}
		return dingtalk.Member{UnionID: "example-union", UserID: "example-employee", DepartmentIDs: []string{"42"}}, nil
	})
	for i, kind := range []string{"user_add_org", "user_modify_org", "own profile", "user_leave_org", "poll", "repeated poll"} {
		t.Run(kind, func(t *testing.T) {
			proof := verifiedLogin(t, verifier, app)
			var confirmed time.Time
			switch kind {
			case "poll", "repeated poll":
				confirmed = proof.authenticatedAt.Add(time.Second)
				directory.now = func() time.Time { return confirmed }
				result, err := directory.Reconcile(ctx, app.OrganizationID)
				if err != nil || result.Departed != 1 {
					t.Fatal("expected one departed employee", result, err)
				}
			default:
				event := directoryEvent(app, kind, kind, time.Now().UnixMilli()+int64(i))
				if kind == "own profile" {
					event.Type = "user_modify_org"
				} else {
					event.UserIDs = []string{other.member.UserID}
				}
				if err := directory.acceptDirectoryEvent(ctx, app, event); err != nil {
					t.Fatal(err)
				}
			}
			verified, err := admitLogin(ctx, verifier, proof)
			if err != nil {
				t.Fatal("eligible login interrupted", err)
			}
			members, err := store.EligibleMembers(ctx, verified.Factor.ID)
			if err != nil || len(members) != 1 || members[0].ID != original.ID {
				t.Fatal("login changed Member", err)
			}
			if !confirmed.IsZero() {
				var intact bool
				err := store.pool.QueryRow(ctx, `SELECT i.verified_at=$2 AND b.employment_confirmed_at=$2 AND i.department_ids='["42"]'
 FROM dingtalk_identities i JOIN member_auth_factor_bindings b USING(member_id,provider_id)
 WHERE i.member_id=$1`, original.ID, confirmed).Scan(&intact)
				if err != nil || !intact {
					t.Fatal("login overwrote newer directory evidence", err)
				}
			}
		})
	}
}

func TestDingTalkLoginCannotOutliveEmployeeGuards(t *testing.T) {
	ctx := t.Context()
	store, _, verifier, app := verifierFixture(t)
	proof := verifiedLogin(t, verifier, app)
	// Simulate a delayed provider response followed by a wait at admission.
	proof.startedAt = proof.authenticatedAt.Add(-2 * time.Minute)
	now := proof.authenticatedAt
	verifier.now = func() time.Time {
		current := now
		now = proof.startedAt.Add(6 * time.Minute)
		return current
	}
	if _, err := admitLogin(ctx, verifier, proof); !errors.Is(err, ErrIneligible) {
		t.Fatal("accepted a proof past guard retention", err)
	}
	var identities int
	if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM dingtalk_identities").Scan(&identities); err != nil || identities != 0 {
		t.Fatal("expired verification left partial state", err)
	}
}

func TestDingTalkLoginRejectsProofAcrossPolledDeparture(t *testing.T) {
	ctx := t.Context()
	store, _, directory, verifier, app, _ := reconciliationFixture(t)
	if _, err := store.pool.Exec(ctx, "UPDATE dingtalk_applications SET auto_reactivate_members=true WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	var stale DingTalkLoginProof
	directory.provider = directoryDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
		// Advance the directory after the poll loaded the source but before
		// sign-in. The polled departure needs its own, later revision.
		event := directoryEvent(app, "other-leave", "user_leave_org", time.Now().UnixMilli())
		event.UserIDs = []string{"another-employee"}
		if err := directory.acceptDirectoryEvent(ctx, app, event); err != nil {
			t.Fatal(err)
		}
		stale = verifiedLogin(t, verifier, app)
		return dingtalk.Member{}, dingtalk.ErrNotMember
	})
	result, err := directory.Reconcile(ctx, app.OrganizationID)
	if err != nil || result.Departed != 1 {
		t.Fatal("expected one departure", result, err)
	}
	if _, err := admitLogin(ctx, verifier, stale); !errors.Is(err, ErrStaleVerification) {
		t.Fatal("old proof reversed a departure", err)
	}
	stale.member.UserID = "changed-employee"
	if _, err := admitLogin(ctx, verifier, stale); !errors.Is(err, ErrStaleVerification) {
		t.Fatal("changed employee ID hid a departure", err)
	}
	fresh := verifiedLogin(t, verifier, app)
	fresh.member.UserID = stale.member.UserID
	if _, err := admitLogin(ctx, verifier, fresh); err != nil {
		t.Fatal("fresh verification could not confirm return", err)
	}
	if _, err := admitLogin(ctx, verifier, stale); !errors.Is(err, ErrStaleVerification) {
		t.Fatal("return with a new employee ID revived an older proof", err)
	}
}

func TestDingTalkLoginAcrossAuthorityAssignment(t *testing.T) {
	ctx := t.Context()
	store, apps, _, verifier, app, member := reconciliationFixture(t)
	api := NewManagementService(store, apps, nil, time.Hour)
	admin := groupAdmin(t, store, app.OrganizationID, 70)
	change := LifecycleChange{Action: "assign", Authority: "local"}
	review, err := api.ChangeLifecycle(ctx, admin, app.OrganizationID, member.ID, change, false)
	if err != nil {
		t.Fatal(err)
	}
	change.Confirmation = review.Confirmation
	own := verifiedLogin(t, verifier, app)
	other := verifiedLogin(t, verifier, app)
	other.member.UserID, other.member.UnionID = "first-login", "other-union"
	if _, err := api.ChangeLifecycle(ctx, admin, app.OrganizationID, member.ID, change, true); err != nil {
		t.Fatal(err)
	}
	if _, err := admitLogin(ctx, verifier, own); !errors.Is(err, ErrStaleVerification) {
		t.Fatal("accepted evidence from the previous authority", err)
	}
	if _, err := admitLogin(ctx, verifier, other); err != nil {
		t.Fatal("another Member's change blocked first admission", err)
	}
	if _, err := admitLogin(ctx, verifier, verifiedLogin(t, verifier, app)); err != nil {
		t.Fatal("new proof failed under current authority", err)
	}
}

func TestDirectoryEventsDoNotProvisionOrCrossBindings(t *testing.T) {
	store, apps, directory, verifier, app, member := reconciliationFixture(t)
	second, err := store.CreateOrganization(t.Context(), OperatorPrincipal(), "Another organization")
	if err != nil {
		t.Fatal(err)
	}
	secondApp, err := apps.Configure(t.Context(), OperatorPrincipal(), second.ID, DingTalkApplicationInput{CorpID: "another-corp", ClientID: "another-client", ClientSecret: "synthetic-secret"})
	if err != nil {
		t.Fatal(err)
	}
	wrong := directoryEvent(secondApp, "leave", "user_leave_org", time.Now().UnixMilli())
	if err := directory.acceptDirectoryEvent(t.Context(), secondApp, wrong); err != nil {
		t.Fatal(err)
	}
	unknown := directoryEvent(app, "unknown", "user_add_org", time.Now().UnixMilli())
	unknown.UserIDs = []string{"unknown"}
	if err := directory.acceptDirectoryEvent(t.Context(), app, unknown); err != nil {
		t.Fatal(err)
	}
	proof := verifiedLogin(t, verifier, app)
	verified, err := admitLogin(t.Context(), verifier, proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeBinding(t.Context(), OperatorPrincipal(), app.OrganizationID, member.ID, verified.Factor.ID); !errors.Is(err, ErrConflict) {
		t.Fatal("unlinked current authority", err)
	}
	if _, err := store.pool.Exec(t.Context(), "UPDATE members SET authority_binding_id=NULL,authority_kind='local', eligibility_revision=eligibility_revision+1 WHERE id=$1", member.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeBinding(t.Context(), OperatorPrincipal(), app.OrganizationID, member.ID, verified.Factor.ID); err != nil {
		t.Fatal(err)
	}
	if err := directory.acceptDirectoryEvent(t.Context(), app, directoryEvent(app, "revoked-binding", "user_leave_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	var count int
	var departed bool
	if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM members").Scan(&count); err != nil || count != 2 {
		t.Fatal("event provisioned a member", err)
	}
	if err := store.pool.QueryRow(t.Context(), "SELECT external_departure FROM members WHERE id=resource_uuid($1,'mbr')", member.ID).Scan(&departed); err != nil || departed {
		t.Fatal("event crossed identity boundary", err)
	}
}

func TestDirectoryDepartureWaitsForIssuanceTransaction(t *testing.T) {
	store, _, directory, _, app, member := reconciliationFixture(t)
	snap, err := readDirectorySnapshot(t.Context(), store.pool, app.OrganizationID, member.ID)
	if err != nil {
		t.Fatal(err)
	}
	transaction, err := store.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	if err := LockMemberOrganization(t.Context(), transaction, app.OrganizationID); err != nil {
		t.Fatal(err)
	}
	if _, err := LockSAMLMemberEvidence(t.Context(), transaction, app.OrganizationID, member.ID, snap.factorID); err != nil {
		t.Fatal(err)
	}
	// A deadline proves that acceptance cannot acknowledge a departure while an
	// earlier validated issuance transaction still holds its eligibility lock.
	bounded, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	event := directoryEvent(app, "ordered-leave", "user_leave_org", time.Now().UnixMilli())
	if err := directory.acceptDirectoryEvent(bounded, app, event); err == nil {
		t.Fatal("event bypassed active issuance transaction")
	}
	if err := transaction.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := directory.acceptDirectoryEvent(t.Context(), app, event); err != nil {
		t.Fatal("event failed after issuance completed", err)
	}
	if _, err := MemberEvidence(t.Context(), store.pool, snap.factorID, member.ID, app.OrganizationID); err == nil {
		t.Fatal("subsequent issuance ignored departure", err)
	}
}
