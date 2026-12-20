package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const dingtalkSynchronizationLock int64 = 685193274

type synchronizationTiming struct{ interval, retry, heartbeat time.Duration }

// RunSynchronization maintains configured applications and their admitted Members.
// A dedicated PostgreSQL session coordinates replicas without occupying the query pool.
// Stream and reconciliation workers can report concurrently.
func (directory *DingTalkDirectory) RunSynchronization(ctx context.Context, report func(SynchronizationReport)) {
	directory.runSynchronization(ctx, synchronizationTiming{15 * time.Minute, 10 * time.Second, 5 * time.Second}, report)
}

func (directory *DingTalkDirectory) runSynchronization(ctx context.Context, timing synchronizationTiming, report func(SynchronizationReport)) {
	for ctx.Err() == nil {
		err := directory.synchronizeAsLeader(ctx, timing, report)
		if err != nil {
			reportDingTalkFailure(ctx, report, "coordination", err, "database")
		}
		if !waitSynchronization(ctx, timing.retry) {
			return
		}
	}
}

func (directory *DingTalkDirectory) synchronizeAsLeader(ctx context.Context, timing synchronizationTiming, report func(SynchronizationReport)) error {
	connect, cancel := context.WithTimeout(ctx, 5*time.Second)
	connection, err := pgx.ConnectConfig(connect, directory.applications.store.pool.Config().ConnConfig.Copy())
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
	err = connection.QueryRow(lock, "SELECT pg_try_advisory_lock($1)", dingtalkSynchronizationLock).Scan(&acquired)
	stop()
	if err != nil || !acquired {
		return err
	}
	work, finish := context.WithCancel(ctx)
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		for waitSynchronization(work, timing.heartbeat) {
			ping, stop := context.WithTimeout(work, 5*time.Second)
			_, err := connection.Exec(ping, "SELECT 1")
			stop()
			if err != nil {
				finish()
				return
			}
		}
	}()
	streamsDone := make(chan struct{})
	go func() { defer close(streamsDone); directory.superviseStreams(work, timing, report) }()
	defer func() { finish(); <-heartbeatDone; <-streamsDone }()
	for work.Err() == nil {
		if err := directory.reconcileAll(work, report); err != nil && !errors.Is(err, ErrSynchronizationIncomplete) {
			reportDingTalkFailure(work, report, "application_inventory", err, "database")
		}
		if !waitSynchronization(work, timing.interval) {
			break
		}
	}
	return work.Err()
}

func reportDingTalkFailure(ctx context.Context, report func(SynchronizationReport), stage string, err error, fallback string) {
	result := SynchronizationReport{Provider: "dingtalk", Stage: stage}
	result.record(err, fallback)
	result.send(ctx, report)
}

// Accumulate across organizations without retaining any source or Member data.
type dingTalkPass struct{ applications, members SynchronizationReport }

func (pass *dingTalkPass) check(ctx context.Context, directory *DingTalkDirectory, organizationID, providerID string) error {
	pass.applications.Checked++
	result, err := directory.reconcileSource(ctx, organizationID, providerID, &pass.members)
	if err != nil && result.Application.ProviderID == "" {
		pass.applications.record(err, "database")
		return err
	}
	pass.members.Checked += result.Checked
	pass.members.Present += result.Present
	pass.members.Departed += result.Departed
	pass.members.Unavailable += result.Unavailable
	pass.members.Conflicts += result.Conflicts
	if !errors.Is(err, ErrSynchronizationIncomplete) {
		pass.members.record(err, "database")
	}
	return err
}

func (pass *dingTalkPass) send(ctx context.Context, report func(SynchronizationReport), prefix string) {
	if len(pass.applications.Failures) > 0 {
		pass.applications.Provider, pass.applications.Stage = "dingtalk", prefix+"application"
		pass.applications.send(ctx, report)
	}
	if len(pass.members.Failures) > 0 {
		pass.members.Provider, pass.members.Stage = "dingtalk", prefix+"membership"
		pass.members.send(ctx, report)
	}
}

func (directory *DingTalkDirectory) reconcileAll(ctx context.Context, report func(SynchronizationReport)) error {
	var pass dingTalkPass
	defer pass.send(ctx, report, "")
	after := "00000000-0000-0000-0000-000000000000"
	incomplete := false
	for {
		rows, err := directory.applications.store.pool.Query(ctx, `SELECT a.organization_id,a.provider_id FROM dingtalk_applications a
 JOIN organizations o ON o.id=a.organization_id AND o.status='enabled'
 WHERE a.enabled AND a.provider_id>$1 ORDER BY a.provider_id LIMIT 100`, after)
		if err != nil {
			return err
		}
		type source struct {
			OrganizationID OrganizationID
			ProviderID     ProviderID
		}
		applications, err := pgx.CollectRows(rows, pgx.RowToStructByPos[source])
		if err != nil {
			return err
		}
		if len(applications) == 0 {
			break
		}
		for _, app := range applications {
			if err := pass.check(ctx, directory, app.OrganizationID.String(), app.ProviderID.String()); err != nil {
				incomplete = true
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			after = app.ProviderID.String()
		}
	}
	if incomplete {
		return ErrSynchronizationIncomplete
	}
	return nil
}

func waitSynchronization(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
