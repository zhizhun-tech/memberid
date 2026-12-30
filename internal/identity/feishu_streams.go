package identity

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

type feishuStreamProvider interface {
	Stream(context.Context, string, string, string, func(), feishu.EventHandler) error
}

// Only the synchronization owner starts these sessions. Drain the previous
// generation before replacing its connection or releasing ownership.
func (apps *FeishuApplications) runConnections(ctx context.Context) {
	provider, ok := apps.provider.(feishuStreamProvider)
	if !ok {
		return
	}
	type session struct {
		source feishuEventSource
		cancel context.CancelFunc
		done   chan struct{}
	}
	running := map[string]session{}
	for {
		wanted := map[string]feishuEventSource{}
		if ctx.Err() == nil {
			rows, err := apps.store.pool.Query(ctx, feishuEventSources)
			if err == nil {
				var sources []feishuEventSource
				sources, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (feishuEventSource, error) { return readEventSource(row) })
				for _, s := range sources {
					s.callback = 0
					wanted[s.id] = s
				}
			}
			if err != nil && ctx.Err() == nil {
				slog.Warn("Cannot read Feishu event subscriptions")
			}
		}
		apps.background.progress.wanted.Store(int64(len(wanted)))
		for id, stream := range running {
			if wanted[id] != stream.source {
				stream.cancel()
				<-stream.done
				delete(running, id)
			}
		}
		if ctx.Err() != nil {
			if len(running) == 0 {
				return
			}
			continue
		}
		for id, s := range wanted {
			if _, exists := running[id]; exists {
				continue
			}
			work, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			running[id] = session{s, stop, done}
			go func() { defer close(done); apps.connect(work, provider, s) }()
		}
		waitSynchronization(ctx, 5*time.Second)
	}
}

func (apps *FeishuApplications) connect(ctx context.Context, provider feishuStreamProvider, s feishuEventSource) {
	var delay time.Duration
	for ctx.Err() == nil {
		var since time.Time
		app, err := apps.lookup(ctx, apps.store.pool, s.organization, s.id)
		if err == nil && app.Enabled && app.Revision == s.revision && app.AuthorizationStatus == "active" {
			secret, err := apps.secret(app)
			if err == nil {
				provider.Stream(ctx, s.app, secret, s.tenant, func() { since = time.Now(); apps.background.progress.connected.Add(1) },
					func(call context.Context, e feishu.Event) error { return apps.acceptEvent(call, s, e) })
			}
		}
		var duration time.Duration
		if !since.IsZero() {
			apps.background.progress.connected.Add(-1)
			duration = time.Since(since)
		}
		if ctx.Err() != nil {
			return
		}
		delay = streamBackoff(delay, duration)
		slog.Warn("Feishu event delivery interrupted. Check provider delivery logs and reconcile the source", "providerId", s.id, "retry", delay)
		if !waitSynchronization(ctx, streamJitter(delay)) {
			return
		}
	}
}
