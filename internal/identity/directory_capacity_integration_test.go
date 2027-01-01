//go:build integration

package identity

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

// The directory stub acknowledges all but the first two employees on
// each source. The first is authoritative and the second is secondary.
type sampleDirectory struct {
	applications, lookups atomic.Int64
	visible               atomic.Bool
	onCheck               func(context.Context, string) error
	onLookup              func(context.Context) error
}

func (p *sampleDirectory) CheckAuthorization(ctx context.Context, client, secret string) error {
	p.applications.Add(1)
	if p.onCheck != nil {
		return p.onCheck(ctx, client)
	}
	return nil
}
func (p *sampleDirectory) Login(_ context.Context, client, _, _, code, _ string) (feishu.Profile, error) {
	return feishu.Profile{TenantKey: client, OpenID: code, Name: "Synthetic"}, nil
}
func (p *sampleDirectory) Membership(ctx context.Context, _, _, id string, field *directory.Fields) (bool, error) {
	if field == nil {
		p.lookups.Add(1)
	}
	if p.onLookup != nil {
		if err := p.onLookup(ctx); err != nil {
			return false, err
		}
	}
	return p.visible.Load() && (id == "sample-1" || id == "sample-2"), nil
}
func (p *sampleDirectory) VerifyMember(ctx context.Context, _, _, _ string, subject dingtalk.Subject, field *directory.Fields) (dingtalk.Member, error) {
	id := subject.UnionID
	departed, err := p.Membership(ctx, "", "", id, field)
	if err != nil {
		return dingtalk.Member{}, err
	}
	if departed {
		return dingtalk.Member{}, dingtalk.ErrNotMember
	}
	return dingtalk.Member{UnionID: id, UserID: id}, nil
}

func sampleFeishuSource(t *testing.T, apps *FeishuApplications, org Organization, client string) Provider {
	t.Helper()
	local, factor := administratorMember(t, apps.store, org.ID, 91)
	principal := administratorActor(t, apps.store, local, factor).Principal()
	enabled := true
	input := ProviderInput{DisplayName: "Sample provider", TenantID: client, ClientID: client, ClientSecret: "synthetic-provider-secret", Enabled: &enabled, AutoCreateMembers: &enabled}
	p, err := NewManagementService(apps.store, nil, apps, 90*24*time.Hour).ConfigureProvider(t.Context(), principal, org.ID, "feishu", "", input)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type skewedFeishu struct{ sampleDirectory }

func (p *skewedFeishu) Membership(_ context.Context, _, _, id string, _ *directory.Fields) (bool, error) {
	p.lookups.Add(1)
	return p.visible.Load() && (id == "sample-901" || id == "sample-900"), nil
}

// The two oldest bindings belong to the large source. Make both departures
// visible after their first confirmation, with no event or interactive lookup.
func TestDirectoryFeishuSkew(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	p := &skewedFeishu{}
	apps, err := NewFeishuApplications(store, key, p)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		size := 901
		if i != 0 {
			org, _ = organizationAndMember(t, store)
			size = 11
		}
		source := sampleFeishuSource(t, apps, org, fmt.Sprintf("cli_skew_%d", i))
		sampleBindings(t, store, org.ID, source.ID, "feishu", size)
	}
	apps.background = newDirectoryBudget(feishuPolicy)
	batch := func() {
		t.Helper()
		if err := apps.CheckApplications(ctx); err != nil {
			t.Fatal(err)
		}
		if result, err := apps.ReconcileMemberships(ctx); err != nil || result.Checked != FeishuMembershipBatchSize {
			t.Fatal("incomplete batch", result, err)
		}
	}
	batch()
	var confirmed int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM member_auth_factor_bindings b
 JOIN authentication_factors f ON f.id=b.authentication_factor_id
 WHERE f.subject IN ('sample-901','sample-900') AND b.employment_revision=2 AND NOT b.employment_departed`).Scan(&confirmed); err != nil || confirmed != 2 {
		t.Fatal("missing initial confirmations", confirmed, err)
	}
	p.applications.Store(0)
	p.lookups.Store(0)
	start := time.Now()
	p.visible.Store(true)
	for range 10 {
		batch()
	}
	var covered, departed, blocked int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE b.employment_revision>1),
 count(*) FILTER(WHERE b.employment_departed),count(*) FILTER(WHERE m.external_departure)
 FROM member_auth_factor_bindings b JOIN members m ON m.id=b.member_id WHERE b.factor_type='feishu'`).Scan(&covered, &departed, &blocked); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	bound := elapsed + 10*feishuPolicy.pause + time.Duration(p.applications.Load()+2*p.lookups.Load())*feishuPolicy.requestSpacing
	t.Logf("covered=%d departures=%d blocked=%d work=%s bound=%s", covered, departed, blocked, elapsed, bound)
	if covered != 1000 || departed != 2 || blocked != 1 || p.lookups.Load() != 1000 || p.applications.Load() != 100 || bound > time.Hour {
		t.Fatal("missed skewed-source coverage or latency target")
	}
}

// Seed only the disposable database. Use normal provider configuration
// and the same constraints, binding types and identifiers as admission.
func sampleBindings(t *testing.T, store *Store, org, provider, kind string, count int) {
	t.Helper()
	ctx := t.Context()
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `CREATE TEMP TABLE sample_bindings ON COMMIT DROP AS
 SELECT gen_random_uuid() AS member,gen_random_uuid() AS factor,gen_random_uuid() AS binding,'sample-'||i AS subject,i
 FROM generate_series(1,$1::int) i`, count)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO members(id,organization_id,display_name)
 SELECT member,$1,'Synthetic' FROM sample_bindings`, org); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO authentication_factors(id,type,provider_id,subject)
 SELECT factor,$1,$2,subject FROM sample_bindings`, kind, provider); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO member_auth_factor_bindings(id,organization_id,member_id,authentication_factor_id,factor_type,provider_id,employment_confirmed_at,employment_revision)
 SELECT binding,$1,member,factor,$2,$3,now(),1 FROM sample_bindings`, org, kind, provider); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE members m SET creation_source='external',creation_provider_id=$1,authority_kind='external',authority_binding_id=s.binding FROM sample_bindings s WHERE s.member=m.id AND s.i%2=1`, provider); err != nil {
			return err
		}
		if kind == "dingtalk" {
			_, err = tx.Exec(ctx, `INSERT INTO dingtalk_identities(member_id,organization_id,provider_id,union_id,external_member_id,verified_at)
 SELECT member,$1,$2,subject,subject,now() FROM sample_bindings`, org, provider)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO feishu_memberships(binding_id,checked_at,attempted_at,departed)
 SELECT binding,now(),now()-i*interval '1 millisecond',false FROM sample_bindings`)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Model an entire missed interval from a successful confirmation to
// committed enforcement. Charge every wait, even those that could overlap.
// All provider decisions, database transactions and interactive probes
// run normally. Model the HTTP calls that the synthetic providers omit.
func TestDirectoryRecoveryCapacity(t *testing.T) {
	n := 20
	if value := os.Getenv("MEMBERID_DIRECTORY_BINDINGS"); value != "" {
		var err error
		n, err = strconv.Atoi(value)
		if err != nil || (n != 100 && n != 1000 && n != 10000) {
			t.Fatal("expected 100, 1000 or 10000")
		}
	}
	for _, mode := range []string{"dingtalk", "dingtalk-webhook", "feishu", "feishu-websocket", "feishu-webhook"} {
		t.Run(mode, func(t *testing.T) {
			kind := mode
			if mode == "feishu-websocket" || mode == "feishu-webhook" {
				kind = "feishu"
			}
			if mode == "dingtalk-webhook" {
				kind = "dingtalk"
			}
			ctx := t.Context()
			store, ding, first, key := applicationFixture(t)
			second, _ := organizationAndMember(t, store)
			p := &sampleDirectory{}
			apps, err := NewFeishuApplications(store, key, p)
			if err != nil {
				t.Fatal(err)
			}
			worker, err := NewDingTalkDirectory(ding, p)
			if err != nil {
				t.Fatal(err)
			}
			apps.Webhook = mode == "feishu-webhook"
			worker.Webhook = mode == "dingtalk-webhook"
			ding.checker = checkDingTalkFunc(func(ctx context.Context, _, client, secret string) error {
				return p.CheckAuthorization(ctx, client, secret)
			})
			var firstSource string
			for i, org := range []Organization{first, second} {
				var source string
				client := fmt.Sprintf("cli_sample_%d", i)
				if kind == "dingtalk" {
					app, err := ding.Configure(ctx, OperatorPrincipal(), org.ID, DingTalkApplicationInput{CorpID: client, ClientID: client, ClientSecret: "synthetic-secret"})
					if err != nil {
						t.Fatal(err)
					}
					source = app.ProviderID
				} else {
					source = sampleFeishuSource(t, apps, org, client).ID
					if mode != "feishu" {
						if _, err := store.pool.Exec(ctx, "UPDATE feishu_applications SET events_enabled=true WHERE provider_id=$1", source); err != nil {
							t.Fatal(err)
						}
					}
				}
				if i == 0 {
					firstSource = source
				}
				sampleBindings(t, store, org.ID, source, kind, n/2)
			}
			worker.background = newDirectoryBudget(dingTalkPolicy)
			apps.background = newDirectoryBudget(feishuPolicy)
			verifier, err := NewDingTalkVerifier(ding, loginDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
				return dingtalk.Member{UnionID: "interactive", UserID: "interactive"}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			rounds := 1
			policy := dingTalkPolicy
			requestsPerBinding := int64(3)
			if kind == "feishu" {
				policy = feishuPolicy
				requestsPerBinding = 2
				rounds = (n + FeishuMembershipBatchSize - 1) / FeishuMembershipBatchSize
			}
			wait := time.Duration(rounds) * policy.pause
			requests := func() int64 { return p.lookups.Load()*requestsPerBinding + p.applications.Load() }
			sweep := func() error {
				for range rounds {
					if kind == "dingtalk" {
						if err := worker.reconcileAll(ctx, nil); err != nil {
							return err
						}
					} else {
						if err := apps.CheckApplications(ctx); err != nil {
							return err
						}
						if _, err := apps.ReconcileMemberships(ctx); err != nil {
							return err
						}
					}
				}
				return nil
			}
			if err := sweep(); err != nil || p.lookups.Load() != int64(n) {
				t.Fatal("initial confirmation", err, p.lookups.Load())
			}
			before, err := directoryCoverage(ctx, store, kind)
			if err != nil || before.eligible != n || before.overdue+before.unchecked+before.expired != 0 || before.remaining == nil {
				t.Fatal("initial coverage", before, err)
			}
			p.applications.Store(0)
			p.lookups.Store(0)
			start := time.Now()
			p.visible.Store(true)
			finished := make(chan error, 1)
			go func() { finished <- sweep() }()
			var lastRestriction time.Duration
			var operations int64
			observe := func() {
				if lastRestriction != 0 {
					return
				}
				var total int
				if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM member_auth_factor_bindings WHERE factor_type=$1 AND employment_departed", kind).Scan(&total); err != nil {
					t.Fatal(err)
				}
				if total == 4 {
					lastRestriction = time.Since(start)
					operations = requests()
				}
			}
			probes := 0
			var maxInteractive time.Duration
			for {
				select {
				case err := <-finished:
					if err != nil {
						t.Fatal(err)
					}
					goto completed
				case <-time.After(20 * time.Millisecond):
					observe()
					probes++
					before := time.Now()
					if kind == "dingtalk" {
						app, lookupErr := verifier.ApplicationSource(ctx, first.ID, firstSource)
						if lookupErr != nil {
							t.Fatal(lookupErr)
						}
						_, err = verifier.Verify(ctx, app.LoginContext(), "interactive")
					} else {
						_, login, lookupErr := apps.LoginSource(ctx, first.ID, firstSource)
						if lookupErr != nil {
							t.Fatal(lookupErr)
						}
						_, err = apps.Verify(ctx, login, "callback", "interactive", "verifier")
					}
					if err != nil {
						t.Fatal(err)
					}
					maxInteractive = max(maxInteractive, time.Since(before))
				}
			}
		completed:
			observe()
			var revisited, departed, blocked, misses int
			if err := store.pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE b.employment_revision>2),count(*) FILTER(WHERE b.employment_departed),count(*) FILTER(WHERE m.external_departure),
 count(*) FILTER(WHERE b.employment_departed<>(f.subject IN ('sample-1','sample-2')) OR m.external_departure<>(f.subject='sample-1'))
 FROM member_auth_factor_bindings b JOIN authentication_factors f ON f.id=b.authentication_factor_id
 JOIN members m ON m.id=b.member_id WHERE b.factor_type=$1`, kind).Scan(&revisited, &departed, &blocked, &misses); err != nil {
				t.Fatal(err)
			}
			elapsed := time.Since(start)
			bound := elapsed + wait + time.Duration(requests())*policy.requestSpacing
			after, err := directoryCoverage(ctx, store, kind)
			if err != nil || after.eligible != n-4 || after.departed != 4 || after.overdue+after.unchecked+after.expired != 0 || after.remaining == nil {
				t.Fatal("final coverage", after, err)
			}
			slowest := lastRestriction + wait + time.Duration(operations)*policy.requestSpacing
			t.Logf("bindings=%d tenants=2 sweeps=1 batches=%d membership=%d authorization=%d work=%s charged=%s slowestCommitBound=%s probes=%d maxLoginProof=%s oldestSeconds=%d departed=%d blocked=%d backlog=%d misses=%d", n, rounds, p.lookups.Load(), p.applications.Load(), elapsed, bound, slowest, probes, maxInteractive, after.oldest, departed, blocked, n-revisited, misses)
			if lastRestriction == 0 || revisited != n || p.lookups.Load() != int64(n) || departed != 4 || blocked != 2 || misses != 0 || n <= 1000 && bound > time.Hour {
				t.Fatal("missed departure, scope, coverage or latency target")
			}
		})
	}
}
