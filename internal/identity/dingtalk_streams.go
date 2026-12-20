package identity

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

type dingTalkStreamProvider interface {
	Stream(context.Context, string, string, func(), func(context.Context, dingtalk.DirectoryEvent) error) error
}

// Reset only after a stable session. A successful handshake followed by
// another immediate disconnect is still a failure to stay connected.
func streamBackoff(previous, connectedFor time.Duration) time.Duration {
	if previous == 0 || connectedFor >= 2*time.Minute {
		return 3 * time.Second
	}
	return min(previous*2, time.Minute)
}

func streamJitter(delay time.Duration) time.Duration {
	return delay - rand.N(delay/5)
}

type applicationStream struct {
	application DingTalkApplication
	cancel      context.CancelFunc
	done        <-chan struct{}
}

func (directory *DingTalkDirectory) superviseStreams(ctx context.Context, timing synchronizationTiming, report func(SynchronizationReport)) {
	provider, ok := directory.provider.(dingTalkStreamProvider)
	if !ok {
		return
	}
	running := make(map[string]applicationStream)
	stopAll := func() {
		for _, stream := range running {
			stream.cancel()
		}
		for id, stream := range running {
			<-stream.done
			delete(running, id)
		}
	}
	defer stopAll()
	for ctx.Err() == nil {
		applications, err := directory.streamApplications(ctx)
		if err != nil {
			stopAll()
			reportDingTalkFailure(ctx, report, "stream_inventory", err, "database")
		} else {
			wanted := make(map[string]DingTalkApplication, len(applications))
			for _, app := range applications {
				wanted[app.ProviderID] = app
			}
			for id, stream := range running {
				app, exists := wanted[id]
				select {
				case <-stream.done:
					stream.cancel()
					delete(running, id)
					continue
				default:
				}
				if !exists || app.Revision != stream.application.Revision || app.ProviderID != stream.application.ProviderID || app.organizationRevision != stream.application.organizationRevision {
					stream.cancel()
					<-stream.done
					delete(running, id)
				}
			}
			for id, app := range wanted {
				if _, exists := running[id]; exists {
					continue
				}
				work, cancel := context.WithCancel(ctx)
				done := make(chan struct{})
				running[id] = applicationStream{app, cancel, done}
				go func() { defer close(done); directory.runApplicationStream(work, provider, app, timing.retry, report) }()
			}
		}
		if !waitSynchronization(ctx, timing.heartbeat) {
			return
		}
	}
}

func (directory *DingTalkDirectory) streamApplications(ctx context.Context) ([]DingTalkApplication, error) {
	rows, err := directory.applications.store.pool.Query(ctx, `SELECT a.organization_id,a.provider_id,a.corp_id,a.client_id,a.revision,o.lifecycle_revision
  FROM dingtalk_applications a JOIN organizations o ON o.id=a.organization_id
  WHERE o.status='enabled' AND a.enabled AND a.authorization_status='active' ORDER BY a.organization_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var applications []DingTalkApplication
	for rows.Next() {
		var app DingTalkApplication
		if err := rows.Scan(ScanKey[Organization](&app.OrganizationID), &app.ProviderID, &app.CorpID, &app.ClientID, &app.Revision, &app.organizationRevision); err != nil {
			return nil, err
		}
		applications = append(applications, app)
	}
	return applications, rows.Err()
}

func (directory *DingTalkDirectory) runApplicationStream(ctx context.Context, provider dingTalkStreamProvider, app DingTalkApplication, retry time.Duration, report func(SynchronizationReport)) {
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	refresh := make(chan struct{}, 1)
	notify := func() {
		select {
		case refresh <- struct{}{}:
		default:
		}
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		var backoff time.Duration
		for work.Err() == nil {
			var connectedFor time.Duration
			credentials, err := directory.applications.loadSource(work, app.OrganizationID, app.ProviderID)
			if err == nil && (credentials.Revision != app.Revision || credentials.ProviderID != app.ProviderID || !credentials.Enabled || credentials.AuthorizationStatus != "active") {
				return
			}
			if err != nil {
				reportDingTalkFailure(work, report, "stream_credentials", err, "database")
			} else {
				stage := "stream_open"
				var started time.Time
				connected := func() {
					started = time.Now()
					stage = "stream_session"
					notify()
				}
				err = provider.Stream(work, credentials.ClientID, credentials.Secret, connected, func(ctx context.Context, event dingtalk.DirectoryEvent) error {
					if err := directory.acceptDirectoryEvent(ctx, app, event); err != nil {
						reportDingTalkFailure(work, report, "stream_event", err, "database")
						return err
					}
					if event.Type != "user_leave_org" {
						notify()
					}
					return nil
				})
				if !started.IsZero() {
					connectedFor = time.Since(started)
				}
				if err != nil {
					reportDingTalkFailure(work, report, stage, err, "upstream_unavailable")
				}
			}
			backoff = streamBackoff(backoff, connectedFor)
			if !waitSynchronization(work, streamJitter(backoff)) {
				return
			}
		}
	}()
	defer func() { cancel(); <-finished }()
	for {
		select {
		case <-work.Done():
			return
		case <-finished:
			return
		case <-refresh:
			// Coalesce notifications. Fresh reads, not event profiles, can restore access.
			// A restart or lost notification is covered by the regular complete pass.
			var pass dingTalkPass
			pass.check(work, directory, app.OrganizationID, app.ProviderID)
			pass.send(work, report, "stream_")
			if !waitSynchronization(work, retry) {
				return
			}
		}
	}
}
