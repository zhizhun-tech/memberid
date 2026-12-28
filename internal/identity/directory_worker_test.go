package identity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

func TestDirectoryRequestSpacing(t *testing.T) {
	for _, policy := range []directoryPolicy{dingTalkPolicy, feishuPolicy} {
		synctest.Test(t, func(t *testing.T) {
			budget := newDirectoryBudget(policy)
			ctx := t.Context()
			start := time.Now()
			for _, source := range []string{"a", "b", "a"} {
				if err := budget.check(ctx, source, directory.WaitRequest); err != nil {
					t.Fatal(err)
				}
			}
			if elapsed := time.Since(start); elapsed != policy.requestSpacing {
				t.Fatal("wrong cross-check or cross-source pacing", elapsed)
			}
			timeout, cancel := context.WithTimeout(ctx, time.Millisecond)
			defer cancel()
			if err := budget.check(timeout, "a", directory.WaitRequest); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("wait ignored cancellation", err)
			}
			if err := directory.WaitRequest(ctx); err != nil || time.Since(start) != policy.requestSpacing+time.Millisecond {
				t.Fatal("interactive check was delayed", err)
			}
		})
	}
}

func TestDirectoryBudget(t *testing.T) {
	ctx := t.Context()
	budget := newDirectoryBudget(feishuPolicy)
	fail := func(ctx context.Context) error {
		directory.ObserveRetry(ctx, &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"120"}}})
		return unavailableProvider(feishu.ErrRateLimited)
	}
	threshold := time.Now().Add(2 * time.Minute)
	if err := budget.check(ctx, "slow", fail); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatal(err)
	}
	s := budget.source("slow")
	if s.blocked.Before(threshold) || s.backoff != 3*time.Second {
		t.Fatal("provider retry delay discarded")
	}
	good := func(context.Context) error { return nil }
	if err := budget.check(ctx, "slow", good); !errors.Is(err, errSourceDeferred) {
		t.Fatal("premature retry", err)
	}
	if err := budget.check(ctx, "healthy", good); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		s.blocked = time.Time{}
		if err := budget.check(ctx, "slow", fail); err == nil {
			t.Fatal("lost error")
		}
	}
	if s.backoff != time.Minute {
		t.Fatal("unbounded backoff", s.backoff)
	}
	s.blocked = time.Time{}
	if err := budget.check(ctx, "slow", good); err != nil || s.backoff != 0 {
		t.Fatal("failed recovery", err)
	}
}

func TestDirectoryFairPages(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var active atomic.Int64
	first := make(chan struct{})
	last := make(chan struct{})
	pages := make([]int, 25)
	for i := range pages {
		pages[i] = i
	}
	var bigVisits atomic.Int64
	runSourcePages(ctx, newDirectoryBudget(dingTalkPolicy), pages, func(id *int) bool {
		if active.Add(1) > directoryConcurrency {
			t.Error("too many parallel lookups")
		}
		defer active.Add(-1)
		switch *id {
		case 0:
			select {
			case <-last:
			case <-ctx.Done():
				t.Error("unavailable source blocked healthy sources")
			}
		case 1:
			if bigVisits.Add(1) == 1 {
				close(first)
				return true
			}
			select {
			case <-last:
			case <-ctx.Done():
				t.Error("large source blocked others")
			}
		case 24:
			select {
			case <-first:
			case <-ctx.Done():
				t.Error("missing first page")
			}
			close(last)
		}
		return false
	})
	if active.Load() != 0 || bigVisits.Load() != 2 {
		t.Fatal("page skipped or work left running")
	}
}

func TestDirectoryStreamBurst(t *testing.T) {
	p := &directoryProgress{}
	r := streamRequests{ready: make(chan struct{}, 1), progress: p}
	for range 1000 {
		r.request([]string{"same"}, false)
	}
	if len(r.ready) != 1 || p.pending.Load() != 1 {
		t.Fatal("did not coalesce")
	}
	<-r.ready
	targets, gap, overflow := r.take()
	if gap || overflow || len(targets) != 1 || targets[0] != "same" {
		t.Fatal("missed target")
	}
	r.request([]string{"same"}, false)
	if len(r.ready) != 1 {
		t.Fatal("lost change during check")
	}
	for range 100 {
		r.request(nil, true)
	}
	<-r.ready
	if ids, gap, overflow := r.take(); !gap || overflow || len(ids) != 1 || ids[0] != "same" || p.pending.Load() != 0 {
		t.Fatal("reconnection lost pending targets")
	}
	for i := range 1001 {
		r.request([]string{fmt.Sprint(i)}, false)
	}
	if ids, _, overflow := r.take(); !overflow || ids != nil {
		t.Fatal("unbounded target list")
	}
}
