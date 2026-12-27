package identity

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

const feishuSynchronizationLock int64 = 685193275

// A dedicated session owns the lock. Cancel and drain all work before
// releasing it so that a normal handoff never overlaps a running pass.
func ownDirectory(ctx context.Context, store *Store, key int64, heartbeat time.Duration, run func(context.Context)) error {
	connect, cancel := context.WithTimeout(ctx, 5*time.Second)
	connection, err := pgx.ConnectConfig(connect, store.pool.Config().ConnConfig.Copy())
	cancel()
	if err != nil {
		return err
	}
	defer func() {
		closeContext, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = connection.Close(closeContext)
	}()
	var acquired bool
	lock, stop := context.WithTimeout(ctx, 5*time.Second)
	err = connection.QueryRow(lock, "SELECT pg_try_advisory_lock($1)", key).Scan(&acquired)
	stop()
	if err != nil || !acquired {
		return err
	}
	work, finish := context.WithCancel(ctx)
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		for waitSynchronization(work, heartbeat) {
			ping, stop := context.WithTimeout(work, 5*time.Second)
			_, err := connection.Exec(ping, "SELECT 1")
			stop()
			if err != nil {
				finish()
				return
			}
		}
	}()
	defer func() { finish(); <-heartbeatDone }()
	run(work)
	return work.Err()
}

// These limits only apply to the elected worker. No foreground request,
// stream receipt or departure waits behind a scan.
const directoryConcurrency = 4
const sourcePageSize = 10

// Pauses control scan cadence. Spacing applies to individual outbound
// requests, including token acquisition. See docs/directory-synchronization.md.
type directoryPolicy struct {
	pause          time.Duration
	requestSpacing time.Duration
}

var (
	dingTalkPolicy = directoryPolicy{pause: 15 * time.Minute, requestSpacing: 100 * time.Millisecond}
	feishuPolicy   = directoryPolicy{pause: time.Minute, requestSpacing: 80 * time.Millisecond}
)

type directoryBudget struct {
	progress directoryProgress
	spacing  time.Duration
	slots    chan struct{}
	mu       sync.Mutex
	sources  map[string]*sourceBudget
}

type sourceBudget struct {
	slot     chan struct{}
	requests directory.RequestBudget
	blocked  time.Time
	backoff  time.Duration
	resume   string // Owned only by the periodic DingTalk loop.
}

func newDirectoryBudget(policy directoryPolicy) *directoryBudget {
	return &directoryBudget{spacing: policy.requestSpacing, slots: make(chan struct{}, directoryConcurrency), sources: make(map[string]*sourceBudget)}
}

func (b *directoryBudget) source(id string) *sourceBudget {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.sources[id]
	if s == nil {
		s = &sourceBudget{slot: make(chan struct{}, 1), requests: directory.RequestBudget{Spacing: b.spacing}}
		b.sources[id] = s
	}
	return s
}

// A deferred source cannot occupy a whole batch ahead of ready work.
// The Feishu loop calls this between its authorization and membership phases.
func (b *directoryBudget) deferredSources() []string {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var ids []string
	for id, s := range b.sources {
		select {
		case s.slot <- struct{}{}:
			if time.Now().Before(s.blocked) {
				ids = append(ids, id)
			}
			<-s.slot
		default:
		}
	}
	return ids
}

var errSourceDeferred = errors.New("directory source in backoff")

func (b *directoryBudget) acquire(ctx context.Context) error {
	if b == nil {
		return ctx.Err()
	}
	select {
	case b.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *directoryBudget) release() {
	if b != nil {
		<-b.slots
	}
}

// Serialize checks on the same application, including Stream recovery.
// Leave the global slot available while waiting for an application.
func (b *directoryBudget) check(ctx context.Context, id string, fn func(context.Context) error) error {
	if b == nil {
		return fn(ctx)
	}
	s := b.source(id)
	select {
	case s.slot <- struct{}{}:
		defer func() { <-s.slot }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if time.Now().Before(s.blocked) {
		return errSourceDeferred
	}
	if err := b.acquire(ctx); err != nil {
		return err
	}
	defer b.release()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	err := fn(directory.WithRequestBudget(ctx, &s.requests))
	switch synchronizationReason(err, "") {
	case "rate_limited", "transport", "timeout", "upstream_unavailable":
		s.backoff = streamBackoff(s.backoff, 0)
		s.blocked = time.Now().Add(streamJitter(s.backoff))
		if s.blocked.Before(s.requests.RetryUntil) {
			s.blocked = s.requests.RetryUntil
		}
	default:
		if err == nil {
			s.backoff = 0
		}
	}
	return err
}

// Return a source with more work to the tail after one page. Drain all
// in-flight calls on cancellation before the owner releases its lock.
func runSourcePages[T any](ctx context.Context, budget *directoryBudget, sources []T, page func(*T) bool) {
	limit := directoryConcurrency
	if budget == nil {
		for i := range sources {
			for ctx.Err() == nil && page(&sources[i]) {
			}
		}
		return
	}
	pending := make([]*T, len(sources))
	for i := range sources {
		pending[i] = &sources[i]
	}
	done := make(chan *T, limit)
	active := 0
	for len(pending) > 0 || active > 0 {
		for active < limit && len(pending) > 0 && ctx.Err() == nil {
			source := pending[0]
			pending = pending[1:]
			active++
			go func() {
				if page(source) {
					done <- source
				} else {
					done <- nil
				}
			}()
		}
		if active == 0 {
			return
		}
		if next := <-done; next != nil {
			pending = append(pending, next)
		}
		active--
	}
}

func (r *SynchronizationReport) add(other SynchronizationReport) {
	r.Checked += other.Checked
	r.Present += other.Present
	r.Pending += other.Pending
	r.Departed += other.Departed
	r.Unavailable += other.Unavailable
	r.PermissionDenied += other.PermissionDenied
	r.Unknown += other.Unknown
	r.Conflicts += other.Conflicts
	if len(other.Failures) > 0 && r.Failures == nil {
		r.Failures = make(map[string]int)
	}
	for reason, count := range other.Failures {
		r.Failures[reason] += count
	}
}
