//go:build integration

package identity

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

func TestDirectoryFeishuOwnership(t *testing.T) {
	store, _, org, key := applicationFixture(t)
	p := &sampleDirectory{}
	apps, err := NewFeishuApplications(store, key, p)
	if err != nil {
		t.Fatal(err)
	}
	source := sampleFeishuSource(t, apps, org, "cli_sample")
	sampleBindings(t, store, org.ID, source.ID, "feishu", 3)
	started, stopped := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	p.onCheck = func(ctx context.Context, _ string) error {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			close(stopped)
			return ctx.Err()
		}
		return nil
	}
	start := func(retry time.Duration) (context.CancelFunc, <-chan struct{}) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			apps.runSynchronization(ctx, synchronizationTiming{time.Hour, retry, 20 * time.Millisecond}, func(r SynchronizationReport) {
				if r.Stage == "membership" {
					if r.Present != 3 || len(r.Failures) != 0 {
						t.Error(r)
					}
					cancel()
				}
			})
		}()
		t.Cleanup(func() { cancel(); waitWorker(t, done) })
		return cancel, done
	}
	stop, done := start(time.Hour)
	waitWorker(t, started)
	if err := ownDirectory(t.Context(), store, feishuSynchronizationLock, time.Second, func(context.Context) { t.Error("overlapping owners") }); err != nil {
		t.Fatal(err)
	}
	_, follower := start(20 * time.Millisecond)
	var terminated bool
	// Only the worker session in this test's own disposable database.
	if err := store.pool.QueryRow(t.Context(), `SELECT pg_terminate_backend(pid) FROM pg_locks
 WHERE locktype='advisory' AND classid=0 AND objid=$1 AND granted
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`, feishuSynchronizationLock).Scan(&terminated); err != nil || !terminated {
		t.Fatal("coordination connection", err)
	}
	waitWorker(t, stopped)
	stop()
	waitWorker(t, done)
	waitWorker(t, follower)
	if calls.Load() != 2 || p.lookups.Load() != 3 {
		t.Fatal("takeover", calls.Load(), p.lookups.Load())
	}
	_, restart := start(time.Hour)
	waitWorker(t, restart)
	if calls.Load() != 3 || p.lookups.Load() != 6 {
		t.Fatal("restart")
	}
}
func TestDirectoryResumeAfterThrottling(t *testing.T) {
	ctx := t.Context()
	store, apps, org, _ := applicationFixture(t)
	app, err := apps.Configure(ctx, OperatorPrincipal(), org.ID, DingTalkApplicationInput{CorpID: "corp", ClientID: "app", ClientSecret: "synthetic-test-secret"})
	if err != nil {
		t.Fatal(err)
	}
	sampleBindings(t, store, org.ID, app.ProviderID, "dingtalk", 23)
	var first string
	if err := store.pool.QueryRow(ctx, "SELECT union_id FROM dingtalk_identities WHERE provider_id=$1 ORDER BY member_id LIMIT 1", app.ProviderID).Scan(&first); err != nil {
		t.Fatal(err)
	}
	calls := 0
	dir, err := NewDingTalkDirectory(apps, directoryDingTalkFunc(func(_ context.Context, _, _, _, id string) (dingtalk.Member, error) {
		calls++
		if id == first {
			return dingtalk.Member{}, dingtalk.ErrRateLimited
		}
		return dingtalk.Member{UnionID: id, UserID: id}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	dir.background = newDirectoryBudget(dingTalkPolicy)
	for _, want := range []int{1, 23} {
		calls = 0
		if err := dir.reconcileAll(ctx, nil); !errors.Is(err, ErrSynchronizationIncomplete) || calls != want {
			t.Fatal("incomplete pass", calls, err)
		}
		dir.background.source(app.ProviderID).blocked = time.Time{}
	}
	dir.provider = &sampleDirectory{}
	if err := dir.reconcileAll(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var checked int
	if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM member_auth_factor_bindings WHERE provider_id=$1 AND employment_revision>1", app.ProviderID).Scan(&checked); err != nil || checked != 23 {
		t.Fatal(checked, err)
	}
}

func TestDirectoryStreamTargetsAndConcurrentDeparture(t *testing.T) {
	store, _, dir, verifier, app, _ := reconciliationFixture(t)
	verifier.provider = loginDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
		return dingtalk.Member{UnionID: "another", UserID: "second", DisplayName: "Synthetic"}, nil
	})
	if _, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, app)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	dir.background = newDirectoryBudget(dingTalkPolicy)
	dir.provider = directoryDingTalkFunc(func(ctx context.Context, _, _, _, id string) (dingtalk.Member, error) {
		if id != "example-union" {
			t.Error("unrelated employee queried")
		}
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return dingtalk.Member{}, ctx.Err()
			}
		}
		return dingtalk.Member{UnionID: id, UserID: "example-employee"}, nil
	})
	provider := &fakeStreamProvider{DingTalkDirectoryProvider: dir.provider, calls: make(chan streamInvocation, 1)}
	go func() { defer close(done); dir.runApplicationStream(ctx, provider, app, 10*time.Millisecond, nil) }()
	t.Cleanup(func() { cancel(); waitWorker(t, done) })
	stream := nextStream(t, provider.calls)
	born := time.Now().UnixMilli()
	event := directoryEvent(app, "start", "user_modify_org", born)
	if err := stream.consume(ctx, event); err != nil {
		t.Fatal(err)
	}
	waitWorker(t, started)
	event.ID = "next"
	event.BornTime++
	for range 5 {
		if err := stream.consume(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	leave := directoryEvent(app, "leave-second", "user_leave_org", born+2)
	leave.UserIDs = []string{"second"}
	if err := stream.consume(ctx, leave); err != nil {
		t.Fatal(err)
	}
	var blocked bool
	if err := store.pool.QueryRow(ctx, `SELECT m.external_departure FROM members m JOIN dingtalk_identities i ON i.member_id=m.id WHERE i.external_member_id='second'`).Scan(&blocked); err != nil || !blocked {
		t.Fatal("departure waited for scan", err)
	}
	close(release)
	eventuallyStream(t, func() bool {
		var revision int64
		if err := store.pool.QueryRow(ctx, "SELECT employment_revision FROM member_auth_factor_bindings WHERE provider_id=$1 AND NOT employment_departed", app.ProviderID).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		return revision > 1 && calls.Load() == 2
	})
	cancel()
	waitWorker(t, done)
	if calls.Load() != 2 || dir.background.progress.pending.Load() != 0 {
		t.Fatal("unmerged duplicate or pending work")
	}
}

type throttledFeishu struct{ sampleDirectory }

func (p *throttledFeishu) Membership(_ context.Context, client, _, _ string, _ *directory.Username) (bool, error) {
	if client == "cli_held" {
		p.lookups.Add(1)
		return false, feishu.ErrRateLimited
	}
	return false, nil
}

func TestDirectoryFeishuMidBatchThrottle(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	p := &throttledFeishu{}
	apps, err := NewFeishuApplications(store, key, p)
	if err != nil {
		t.Fatal(err)
	}
	held := sampleFeishuSource(t, apps, org, "cli_held")
	sampleBindings(t, store, org.ID, held.ID, "feishu", 200)
	other, _ := organizationAndMember(t, store)
	healthy := sampleFeishuSource(t, apps, other, "cli_ready")
	sampleBindings(t, store, other.ID, healthy.ID, "feishu", 100)
	apps.background = newDirectoryBudget(feishuPolicy)
	// All of the oldest 100 belong to a source that passes the credential
	// check but is throttled on its first membership lookup.
	if err := apps.CheckApplications(ctx); err != nil {
		t.Fatal(err)
	}
	report := SynchronizationReport{}
	result, err := apps.reconcileMemberships(ctx, &report)
	if !errors.Is(err, ErrFeishuReconciliationIncomplete) || result.Checked != 100 || result.Present != 99 || p.lookups.Load() != 1 || report.Failures["rate_limited"] != 1 {
		t.Fatal("lost healthy work or exceeded budget", result, report, err)
	}
}

func TestDirectoryLagAndRecovery(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	p := &sampleDirectory{}
	apps, err := NewFeishuApplications(store, key, p)
	if err != nil {
		t.Fatal(err)
	}
	held := sampleFeishuSource(t, apps, org, "cli_held")
	other, _ := organizationAndMember(t, store)
	healthy := sampleFeishuSource(t, apps, other, "cli_active")
	sampleBindings(t, store, org.ID, held.ID, "feishu", 4)
	sampleBindings(t, store, other.ID, healthy.ID, "feishu", 3)
	if _, err := store.pool.Exec(ctx, `UPDATE member_auth_factor_bindings b SET employment_confirmed_at=CASE WHEN f.subject<>'sample-2' THEN now()-interval '73 hours' END FROM authentication_factors f WHERE f.id=b.authentication_factor_id AND b.provider_id=$1`, held.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE feishu_memberships fm SET checked_at=b.employment_confirmed_at FROM member_auth_factor_bindings b WHERE b.id=fm.binding_id AND b.provider_id=$1`, held.ID); err != nil {
		t.Fatal(err)
	}
	apps.background = newDirectoryBudget(feishuPolicy)
	p.onCheck = func(ctx context.Context, client string) error {
		if client == "cli_held" {
			return feishu.ErrRateLimited
		}
		return nil
	}
	for range 3 {
		if err := apps.CheckApplications(ctx); !errors.Is(err, ErrProviderUnavailable) {
			t.Fatal(err)
		}
		report := SynchronizationReport{}
		result, err := apps.reconcileMemberships(ctx, &report)
		if !errors.Is(err, ErrFeishuReconciliationIncomplete) || result.Present != 3 || report.Failures["backoff"] != 1 {
			t.Fatal("other tenant failed", result, report, err)
		}
		c, err := directoryCoverage(ctx, store, "feishu")
		if err != nil || c.overdue != 3 || c.unchecked != 1 || c.expired != 2 || c.oldest < 73*3600 || c.remaining == nil {
			t.Fatal(c, err)
		}
	}
	p.onCheck = nil
	apps.background.source(held.ID).blocked = time.Time{}
	begin := time.Now()
	if err := apps.CheckApplications(ctx); err != nil {
		t.Fatal(err)
	}
	if result, err := apps.ReconcileMemberships(ctx); err != nil || result.Present != 7 {
		t.Fatal(result, err)
	}
	c, err := directoryCoverage(ctx, store, "feishu")
	if err != nil || c.eligible != 7 || c.overdue+c.expired+c.unchecked != 0 || c.remaining == nil {
		t.Fatal("recovery", c, err)
	}
	t.Log("one recovery batch", time.Since(begin))
}

func TestDirectoryProfileAndEvidence(t *testing.T) {
	ctx := t.Context()
	store, apps, dir, _, app, member := reconciliationFixture(t)
	service := NewManagementService(store, apps, nil, time.Hour)
	admin := groupAdmin(t, store, app.OrganizationID, 84)
	if _, err := store.pool.Exec(ctx, "UPDATE member_auth_factor_bindings SET employment_confirmed_at=now()-interval '72 hours' WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.PutMemberEmail(ctx, admin, app.OrganizationID, member.ID, MemberEmailInput{Address: "synthetic@example.test"}); err != nil {
		t.Fatal(err)
	}
	dir.provider = directoryDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
		return dingtalk.Member{UnionID: "wrong", UserID: "example-employee", DisplayName: "Changed"}, nil
	})
	if _, err := dir.Reconcile(ctx, app.OrganizationID); !errors.Is(err, ErrSynchronizationIncomplete) {
		t.Fatal(err)
	}
	c, err := directoryCoverage(ctx, store, "dingtalk")
	if err != nil || c.expired != 1 || c.remaining != nil {
		t.Fatal("profile or mismatched identity refreshed evidence", c, err)
	}
	dir.provider = directoryDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
		return dingtalk.Member{UnionID: "example-union", UserID: "example-employee"}, nil
	})
	if result, err := dir.Reconcile(ctx, app.OrganizationID); err != nil || result.Present != 1 {
		t.Fatal(result, err)
	}
	c, err = directoryCoverage(ctx, store, "dingtalk")
	if err != nil || c.expired != 0 || c.remaining == nil {
		t.Fatal("positive employment without optional profile fields", c, err)
	}
}
