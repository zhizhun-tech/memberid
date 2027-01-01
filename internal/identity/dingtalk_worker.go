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
		// The leader shares per-source request spacing with local event checks.
		worker.background = worker.events
		defer worker.background.progress.monitor(work, worker.applications.store, "dingtalk")()
		streamsDone := make(chan struct{})
		go func() {
			defer close(streamsDone)
			if worker.Webhook {
				worker.recoverCallbacks(work, timing.retry, report)
			} else {
				worker.superviseStreams(work, timing, report)
			}
		}()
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
	// The operator summary groups these unresolved checks as unavailable.
	// Keep the more specific worker counts consistent with the failure reasons.
	unknown, denied := scan.report.Failures["membership_unknown"], scan.report.Failures["permission_denied"]
	pass.members.Unknown += unknown
	pass.members.PermissionDenied += denied
	pass.members.Unavailable += result.Unavailable - unknown - denied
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

// Receipts can arrive on any replica. Only the elected worker spends the
// background lookup budget. The partial index is empty when there is no work.
func (directory *DingTalkDirectory) recoverCallbacks(ctx context.Context, retry time.Duration, report func(SynchronizationReport)) {
	for ctx.Err() == nil {
		if err := directory.checkPending(ctx, report); err != nil {
			reportDingTalkFailure(ctx, report, "callback_inventory", err, "database")
		}
		if !waitSynchronization(ctx, retry) {
			return
		}
	}
}

func (directory *DingTalkDirectory) checkPending(ctx context.Context, report func(SynchronizationReport)) error {
	rows, err := directory.applications.store.pool.Query(ctx, `SELECT DISTINCT i.organization_id,i.provider_id
 FROM dingtalk_identities i JOIN dingtalk_applications a ON a.provider_id=i.provider_id JOIN organizations o ON o.id=i.organization_id
 WHERE i.pending_directory_check AND o.status='enabled' AND a.enabled AND a.authorization_status='active'
 ORDER BY i.organization_id,i.provider_id`)
	if err != nil {
		return err
	}
	scans, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (dingTalkScan, error) {
		scan := dingTalkScan{stream: true}
		err := row.Scan(ScanKey[Organization](&scan.organization), &scan.provider)
		return scan, err
	})
	if err != nil {
		return err
	}
	if directory.background != nil {
		directory.background.progress.pending.Store(int64(len(scans)))
	}
	runSourcePages(ctx, directory.background, scans, func(scan *dingTalkScan) bool { return directory.nextPage(ctx, scan) })
	var pass dingTalkPass
	for i := range scans {
		pass.record(&scans[i])
	}
	pass.send(ctx, report, "callback_")
	return ctx.Err()
}
