package identity

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

const FeishuMembershipBatchSize = 100

type feishuMembershipSnapshot struct {
	feishuMembershipEligibility
	authoritative      bool
	eventRevision      int64
	pending            string
	employmentRevision int64
	departed           bool
}

type feishuMembershipEligibility struct {
	lastDepartureRevision                                                         int64
	organizationID, providerID, memberID, bindingID, bindingStatus                string
	factorID, factorStatus, openID, tenantKey, clientID                           string
	organizationRevision, memberRevision, providerRevision, authorizationRevision int64
	enabled                                                                       bool
	authorizationStatus                                                           string
	waiting                                                                       string
}

func readFeishuMembership(ctx context.Context, db queryer, bindingID string, lock bool) (feishuMembershipSnapshot, error) {
	var value feishuMembershipSnapshot
	query := `SELECT o.id,a.provider_id,m.id,b.id::text,b.status,f.id,f.status,f.subject,a.tenant_key,a.client_id,
 b.employment_revision,b.last_departure_revision,b.employment_departed,o.lifecycle_revision,m.eligibility_revision,a.revision,a.authorization_revision,a.enabled,a.authorization_status,coalesce(fm.waiting,''),coalesce(fm.event_revision,0),coalesce(fm.pending_check,''),coalesce(b.id=m.authority_binding_id,false)
 FROM member_auth_factor_bindings b
 LEFT JOIN feishu_memberships fm ON fm.binding_id=b.id
 JOIN members m ON m.id=b.member_id AND m.organization_id=b.organization_id
 JOIN organizations o ON o.id=m.organization_id
 JOIN authentication_factors f ON f.id=b.authentication_factor_id AND f.type='feishu'
 JOIN feishu_applications a ON a.organization_id=o.id AND a.provider_id=f.provider_id
 WHERE b.id=$1 AND b.factor_type='feishu' AND b.provider_id=a.provider_id AND o.status='enabled'`
	if lock {
		query += " FOR UPDATE OF a,f,b,m"
	}
	err := db.QueryRow(ctx, query, bindingID).Scan(ScanKey[Organization](&value.organizationID), &value.providerID, ScanKey[Member](&value.memberID), &value.bindingID, &value.bindingStatus,
		ScanKey[Factor](&value.factorID), &value.factorStatus, &value.openID, &value.tenantKey, &value.clientID,
		&value.employmentRevision, &value.lastDepartureRevision, &value.departed, &value.organizationRevision, &value.memberRevision, &value.providerRevision, &value.authorizationRevision, &value.enabled, &value.authorizationStatus, &value.waiting, &value.eventRevision, &value.pending, &value.authoritative)
	return value, storageError(err)
}

// Frozen pre-54 departure predicate used only by the offline exporter.
const feishuDeparture = `EXISTS(SELECT 1 FROM feishu_memberships fm
 JOIN member_auth_factor_bindings fb ON fb.id=fm.binding_id
 WHERE fb.member_id=m.id AND fb.factor_type='feishu' AND fm.departed)`

func (apps *FeishuApplications) observeMembership(ctx context.Context, snapshot feishuMembershipSnapshot) (feishuMembershipSnapshot, bool, error) {
	if !snapshot.enabled || snapshot.authorizationStatus != "active" || snapshot.factorStatus != "active" || snapshot.organizationID == apps.store.systemOrganizationID {
		return snapshot, false, ErrIneligible
	}
	// Persist retry ordering independently of authoritative membership evidence.
	if _, err := apps.store.pool.Exec(ctx, `INSERT INTO feishu_memberships(binding_id,attempted_at) VALUES($1,clock_timestamp())
 ON CONFLICT(binding_id) DO UPDATE SET attempted_at=EXCLUDED.attempted_at`, snapshot.bindingID); err != nil {
		return snapshot, false, err
	}
	var fields *directory.Fields
	if snapshot.authoritative {
		fields = selectedFields(ctx, apps.store.pool, snapshot.providerID)
	}
	waiting, departed, err := apps.lookupMembership(ctx, snapshot, fields)
	if snapshot.pending == "departure" && (err != nil || waiting != "") && ctx.Err() == nil && !errors.Is(err, ErrConflict) {
		// A trusted notice was already committed. An inconclusive directory
		// result cannot displace it. Leave cancellation for the next owner.
		slog.Warn("Applying Feishu departure after inconclusive verification", "providerId", snapshot.providerID)
		waiting, departed = "", true
	} else if err != nil {
		apps.store.profileReadFailure(ctx, snapshot.bindingID, fields, err)
		return snapshot, false, err
	}
	observedAt := time.Now().UTC()
	err = pgx.BeginFunc(ctx, apps.store.pool, func(tx pgx.Tx) error {
		if departed {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
		}
		var id string
		if err := tx.QueryRow(ctx, "SELECT id FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](snapshot.organizationID)).Scan(ScanKey[Organization](&id)); err != nil {
			return storageError(err)
		}
		current, err := readFeishuMembership(ctx, tx, snapshot.bindingID, true)
		if err != nil {
			return err
		}
		if current.eventRevision != snapshot.eventRevision || current.pending != snapshot.pending || current.feishuMembershipEligibility != snapshot.feishuMembershipEligibility || !observedAt.Add(time.Minute).After(time.Now()) {
			return ErrConflict
		}
		if current.employmentRevision != snapshot.employmentRevision {
			if departed || snapshot.waiting != "" {
				return ErrConflict
			}
			// Another check confirmed the same employment. Preserve its newer evidence.
			snapshot = current
			return nil
		}
		if waiting != "" && !departed {
			if _, err := tx.Exec(ctx, "UPDATE feishu_memberships SET waiting=$2,checked_at=$3,pending_check='' WHERE binding_id=$1", snapshot.bindingID, waiting, observedAt); err != nil {
				return err
			}
			snapshot.waiting = waiting
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE feishu_memberships SET departed=$2,checked_at=$3,waiting=$4,pending_check='' WHERE binding_id=$1`, snapshot.bindingID, departed, observedAt, waiting); err != nil {
			return err
		}
		if err := recordEmployment(ctx, tx, snapshot.bindingID, observedAt, departed, false); err != nil {
			return err
		}
		if !departed {
			if err = applyDirectoryProfile(ctx, tx, snapshot.bindingID, fields); err != nil {
				return err
			}
		}
		snapshot, err = readFeishuMembership(ctx, tx, snapshot.bindingID, false)
		return err
	})
	return snapshot, departed, err
}

func (apps *FeishuApplications) lookupMembership(ctx context.Context, snapshot feishuMembershipSnapshot, fields *directory.Fields) (string, bool, error) {
	app, err := apps.lookup(ctx, apps.store.pool, snapshot.organizationID, snapshot.providerID)
	if err != nil {
		return "", false, err
	}
	if app.Revision != snapshot.providerRevision || app.authorizationRevision != snapshot.authorizationRevision || app.TenantID != snapshot.tenantKey || app.ClientID != snapshot.clientID {
		return "", false, ErrConflict
	}
	secret, err := apps.secret(app)
	if err != nil {
		return "", false, err
	}

	check, cancel := context.WithTimeout(ctx, 20*time.Second)
	waiting := snapshot.waiting
	var departed bool
	if waiting != "" {
		provider, ok := apps.provider.(feishuDirectory)
		if !ok {
			cancel()
			return "", false, ErrProviderUnavailable
		}
		employee, lookupErr := provider.Employee(check, app.ClientID, secret, snapshot.openID, fields)
		if lookupErr != nil {
			cancel()
			return "", false, membershipProviderError(lookupErr)
		}
		if employee.OpenID != snapshot.openID || employee.Frozen {
			cancel()
			return "", false, feishu.ErrMembershipUnknown
		}
		departed = employee.Departed || employee.Cancelled
		if !departed {
			waiting = employee.Waiting
		}
	} else {
		departed, err = apps.provider.Membership(check, app.ClientID, secret, snapshot.openID, fields)
	}
	cancel()
	if errors.Is(err, feishu.ErrAuthorizationDenied) {
		// Confirm a source-level failure with the application credentials; it is
		// never an employee departure and cannot clear stored departure evidence.
		if snapshot.pending != "departure" {
			apps.checkAuthorization(ctx, app, secret, snapshot.organizationRevision)
		}
		return "", false, unavailableProvider(err)
	}
	if err != nil {
		return "", false, membershipProviderError(err)
	}
	return waiting, departed, nil
}

// Preserve the two specific membership outcomes. Other provider failures
// remain unavailable even if a transport supplies an unrecognized error.
func membershipProviderError(err error) error {
	if errors.Is(err, feishu.ErrPermissionDenied) || errors.Is(err, feishu.ErrMembershipUnknown) {
		return err
	}
	return unavailableProvider(err)
}

type FeishuReconciliation = MembershipCounts

var ErrFeishuReconciliationIncomplete = errors.New("Feishu membership reconciliation incomplete")

// ReconcileMemberships visits a bounded, oldest-attempted batch of existing
// bindings. Durable ordering resumes after a restart and prevents a failing
// identity from starving the rest. It performs no directory discovery/provisioning.
func (apps *FeishuApplications) ReconcileMemberships(ctx context.Context) (FeishuReconciliation, error) {
	return apps.reconcileMemberships(ctx, nil)
}

func (apps *FeishuApplications) reconcileMemberships(ctx context.Context, report *SynchronizationReport) (FeishuReconciliation, error) {
	var totals SynchronizationReport
	selected, err := apps.checkOldestMemberships(ctx, &totals, nil, false)
	if err == nil && len(selected) > 0 && totals.Checked < FeishuMembershipBatchSize {
		// A source can pass authorization but hit a limit on its first
		// membership call. Fill unused slots once, excluding prior sources.
		_, err = apps.checkOldestMemberships(ctx, &totals, selected, false)
	}
	if report != nil {
		report.add(totals)
	}
	if err == nil && len(totals.Failures) > 0 {
		err = ErrFeishuReconciliationIncomplete
	}
	return totals.MembershipCounts, err
}

// Return the selected sources only when the query filled its limit.
func (apps *FeishuApplications) checkOldestMemberships(ctx context.Context, totals *SynchronizationReport, exclude []string, events bool) ([]string, error) {
	limit := FeishuMembershipBatchSize - totals.Checked
	// Choose the oldest work globally. Per-source fairness belongs in
	// page execution, so small sources cannot repeatedly displace older work.
	rows, err := apps.store.pool.Query(ctx, `SELECT b.provider_id::text,b.id::text
 FROM member_auth_factor_bindings b
 JOIN authentication_factors f ON f.id=b.authentication_factor_id AND f.type='feishu' AND f.status='active'
 JOIN organizations o ON o.id=b.organization_id AND o.status='enabled'
 JOIN feishu_applications a ON a.organization_id=o.id AND a.provider_id=f.provider_id AND a.enabled AND a.authorization_status='active'
 LEFT JOIN feishu_memberships fm ON fm.binding_id=b.id
 WHERE b.factor_type='feishu' AND b.status='active' AND CASE WHEN $4 THEN fm.pending_check<>'' ELSE NOT b.employment_departed END
 AND NOT coalesce(b.provider_id=ANY($3::text[]::uuid[]),false)
 ORDER BY coalesce(b.provider_id=ANY($2::text[]::uuid[]),false),
 fm.attempted_at NULLS FIRST,b.id LIMIT $1`, limit, apps.background.deferredSources(), exclude, events)
	if err != nil {
		return nil, err
	}
	type source struct {
		provider string
		ids      []string
		result   SynchronizationReport
	}
	var sources []source
	byProvider := make(map[string]int)
	selectedCount := 0
	for rows.Next() {
		selectedCount++
		var provider, id string
		if err := rows.Scan(&provider, &id); err != nil {
			rows.Close()
			return nil, err
		}
		i, exists := byProvider[provider]
		if !exists {
			i = len(sources)
			sources = append(sources, source{provider: provider})
			byProvider[provider] = i
		}
		sources[i].ids = append(sources[i].ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	runSourcePages(ctx, apps.background, sources, func(s *source) bool {
		for range min(len(s.ids), sourcePageSize) {
			if ctx.Err() != nil {
				return false
			}
			id := s.ids[0]
			s.ids = s.ids[1:]
			mode := "periodic"
			if events {
				mode = "events"
			}
			if err := apps.checkBinding(ctx, s.provider, id, mode, &s.result); ctx.Err() != nil || errors.Is(err, errSourceDeferred) {
				return false
			}
		}
		return len(s.ids) > 0
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var providers []string
	for i := range sources {
		totals.add(sources[i].result)
		if selectedCount == limit && exclude == nil {
			providers = append(providers, sources[i].provider)
		}
	}
	return providers, nil
}

// RunSynchronization checks immediately on startup, then one minute after each
// completed batch. Cancellation interrupts in-flight provider requests.
func (apps *FeishuApplications) RunSynchronization(ctx context.Context, report func(SynchronizationReport)) {
	if apps == nil {
		return
	}
	timing := synchronizationTiming{feishuPolicy.pause, 10 * time.Second, 5 * time.Second}
	apps.runSynchronization(ctx, timing, report)
}

func (apps *FeishuApplications) runSynchronization(ctx context.Context, timing synchronizationTiming, report func(SynchronizationReport)) {
	for ctx.Err() == nil {
		err := ownDirectory(ctx, apps.store, feishuSynchronizationLock, timing.heartbeat, func(work context.Context) {
			worker := *apps
			worker.background = newDirectoryBudget(feishuPolicy)
			defer worker.background.progress.monitor(work, worker.store, "feishu")()
			var tasks sync.WaitGroup
			tasks.Go(func() { worker.runPending(work, report) })
			if !worker.Webhook {
				tasks.Go(func() { worker.runConnections(work) })
			}
			worker.runBatches(work, timing.interval, report)
			tasks.Wait()
		})
		if err != nil {
			failure := SynchronizationReport{Provider: "feishu", Stage: "coordination"}
			failure.record(err, "database")
			failure.send(ctx, report)
		}
		if !waitSynchronization(ctx, timing.retry) {
			return
		}
	}
}

func (apps *FeishuApplications) runPending(ctx context.Context, report func(SynchronizationReport)) {
	for ctx.Err() == nil {
		result := SynchronizationReport{Provider: "feishu", Stage: "events"}
		_, err := apps.checkOldestMemberships(ctx, &result, nil, true)
		result.record(err, "database")
		if result.Checked > 0 || len(result.Failures) > 0 {
			result.send(ctx, report)
		}
		if !waitSynchronization(ctx, 2*time.Second) {
			return
		}
	}
}

func (apps *FeishuApplications) runBatches(ctx context.Context, interval time.Duration, report func(SynchronizationReport)) {
	for ctx.Err() == nil {
		applications := SynchronizationReport{Provider: "feishu", Stage: "application"}
		if err := apps.checkApplications(ctx, &applications); err != nil {
			if !errors.Is(err, ErrProviderUnavailable) {
				applications.record(err, "database")
			}
			applications.send(ctx, report)
		}
		if ctx.Err() != nil {
			return
		}
		members := SynchronizationReport{Provider: "feishu", Stage: "membership"}
		result, err := apps.reconcileMemberships(ctx, &members)
		if !errors.Is(err, ErrFeishuReconciliationIncomplete) {
			members.record(err, "database")
		}
		members.MembershipCounts = result
		if len(applications.Failures) == 0 && len(members.Failures) == 0 && ctx.Err() == nil {
			apps.background.progress.completed.Store(time.Now().Unix())
		}
		members.send(ctx, report)
		if ctx.Err() != nil {
			return
		}
		if !waitSynchronization(ctx, interval) {
			return
		}
	}
}

func (apps *FeishuApplications) checkBinding(ctx context.Context, provider, id, mode string, outcome *SynchronizationReport) error {

	var snapshot feishuMembershipSnapshot
	var departed bool
	err := apps.background.check(ctx, provider, func(call context.Context) error {
		outcome.Checked++
		var checkErr error
		snapshot, checkErr = readFeishuMembership(call, apps.store.pool, id, false)
		if checkErr != nil {
			return checkErr
		}
		if snapshot.providerID != provider || snapshot.bindingStatus != "active" || (mode == "events" && snapshot.pending == "") || (mode == "periodic" && snapshot.departed) {
			return ErrConflict
		}
		snapshot, departed, checkErr = apps.observeMembership(call, snapshot)
		return checkErr
	})
	outcome.record(err, "database")
	switch {
	case ctx.Err() != nil:
		return err
	case errors.Is(err, errSourceDeferred):
		return err
	case errors.Is(err, feishu.ErrPermissionDenied):
		outcome.PermissionDenied++
	case errors.Is(err, feishu.ErrMembershipUnknown):
		outcome.Unknown++
	case errors.Is(err, ErrConflict), errors.Is(err, ErrIneligible), errors.Is(err, ErrNotFound):
		outcome.Conflicts++
	case err != nil:
		outcome.Unavailable++
	case departed:
		outcome.Departed++
	case snapshot.waiting != "":
		outcome.Pending++
	default:
		outcome.Present++
	}
	return err
}

// ReconcileSource is an explicit operator request, including potential
// returns. Visit each eligible binding once, without the global due queue.
func (apps *FeishuApplications) ReconcileSource(ctx context.Context, organizationID, providerID string) (MembershipCounts, error) {
	var result SynchronizationReport
	org, err := apps.store.Organization(ctx, ParseKey[Organization](organizationID))
	if err != nil {
		return result.MembershipCounts, err
	}
	app, err := apps.lookup(ctx, apps.store.pool, organizationID, providerID)
	if err != nil {
		return result.MembershipCounts, err
	}
	if !app.Enabled || org.Status != "enabled" {
		return result.MembershipCounts, ErrIneligible
	}
	secret, err := apps.secret(app)
	if err != nil {
		return result.MembershipCounts, err
	}
	if err = apps.checkAuthorization(ctx, app, secret, org.lifecycleRevision); err != nil {
		return result.MembershipCounts, err
	}
	worker := *apps
	worker.background = newDirectoryBudget(feishuPolicy)
	var after *string
	for {
		rows, err := apps.store.pool.Query(ctx, `SELECT b.id::text FROM member_auth_factor_bindings b
   JOIN authentication_factors f ON f.id=b.authentication_factor_id AND f.status='active'
   WHERE b.organization_id=$1 AND b.provider_id=$2 AND b.status='active' AND b.factor_type='feishu'
   AND ($3::uuid IS NULL OR b.id>$3) ORDER BY b.id LIMIT $4`, organizationID, providerID, after, FeishuMembershipBatchSize)
		if err != nil {
			return result.MembershipCounts, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return result.MembershipCounts, err
		}
		for _, id := range ids {
			if err = worker.checkBinding(ctx, providerID, id, "full", &result); err != nil && (ctx.Err() != nil || errors.Is(err, errSourceDeferred)) {
				return result.MembershipCounts, ErrFeishuReconciliationIncomplete
			}
			after = &id
		}
		if len(ids) < FeishuMembershipBatchSize {
			break
		}
	}
	current, err := apps.lookup(ctx, apps.store.pool, organizationID, providerID)
	if err != nil || current.Revision != app.Revision || current.AuthorizationStatus != "active" || len(result.Failures) > 0 || result.Pending > 0 {
		return result.MembershipCounts, ErrFeishuReconciliationIncomplete
	}
	return result.MembershipCounts, nil
}
