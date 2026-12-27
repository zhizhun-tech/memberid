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
	directory.runSynchronization(ctx, synchronizationTiming{dingTalkPolicy.pause, 10 * time.Second, 5 * time.Second}, report)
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
	return ownDirectory(ctx, directory.applications.store, dingtalkSynchronizationLock, timing.heartbeat, func(work context.Context) {
		work, finish := context.WithCancel(work)
		worker := *directory
		worker.background = newDirectoryBudget(dingTalkPolicy)
		defer worker.background.progress.monitor(work, worker.applications.store, "dingtalk")()
		streamsDone := make(chan struct{})
		go func() { defer close(streamsDone); worker.superviseStreams(work, timing, report) }()
		defer func() { finish(); <-streamsDone }()
		for work.Err() == nil {
			if err := worker.reconcileAll(work, report); err == nil {
				worker.background.progress.completed.Store(time.Now().Unix())
			} else if !errors.Is(err, ErrSynchronizationIncomplete) {
				reportDingTalkFailure(work, report, "application_inventory", err, "database")
			}
			if !waitSynchronization(work, timing.interval) {
				break
			}
		}
	})
}

func reportDingTalkFailure(ctx context.Context, report func(SynchronizationReport), stage string, err error, fallback string) {
	result := SynchronizationReport{Provider: "dingtalk", Stage: stage}
	result.record(err, fallback)
	result.send(ctx, report)
}

// Accumulate across organizations without retaining any source or Member data.
type dingTalkPass struct{ applications, members SynchronizationReport }

func (pass *dingTalkPass) record(scan *dingTalkScan) {
	result, err := scan.result, scan.err
	if !scan.stream {
		pass.applications.Checked++
	}
	if err != nil && result.Application.ProviderID == "" {
		pass.applications.record(err, "database")
		return
	}
	pass.members.add(scan.report)
	pass.members.Checked += result.Checked
	pass.members.Present += result.Present
	pass.members.Departed += result.Departed
	pass.members.Unavailable += result.Unavailable
	pass.members.Conflicts += result.Conflicts
	if !errors.Is(err, ErrSynchronizationIncomplete) {
		pass.members.record(err, "database")
	}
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
	var scans []dingTalkScan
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
			scans = append(scans, dingTalkScan{organization: app.OrganizationID.String(), provider: app.ProviderID.String()})
		}
		after = applications[len(applications)-1].ProviderID.String()
	}
	runSourcePages(ctx, directory.background, scans, func(scan *dingTalkScan) bool { return directory.nextPage(ctx, scan) })
	if ctx.Err() != nil {
		return ctx.Err()
	}
	incomplete := false
	for i := range scans {
		pass.record(&scans[i])
		incomplete = incomplete || scans[i].err != nil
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
