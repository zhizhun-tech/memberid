package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

var ErrSynchronizationIncomplete = errors.New("DingTalk directory synchronization incomplete")
var errDingTalkMissingMapping = fmt.Errorf("%w: missing DingTalk employee mapping", ErrProviderUnavailable)

type DingTalkReconciliation struct {
	Application DingTalkApplication `json:"application"`
	Checked     int                 `json:"checked"`
	Present     int                 `json:"present"`
	Departed    int                 `json:"departed"`
	Unavailable int                 `json:"unavailable"`
	Conflicts   int                 `json:"conflicts"`
}

// Reconcile refreshes existing admitted identities; it never discovers or provisions Members.
// Unknown directory failures preserve stored evidence and are reported as incomplete work.
func (directory *DingTalkDirectory) Reconcile(ctx context.Context, organizationID string) (DingTalkReconciliation, error) {
	return directory.ReconcileSource(ctx, organizationID, "")
}

func (directory *DingTalkDirectory) ReconcileSource(ctx context.Context, organizationID, providerID string) (DingTalkReconciliation, error) {
	scan := dingTalkScan{organization: organizationID, provider: providerID, includeDeparted: true}
	for directory.nextPage(ctx, &scan) {
	}
	return scan.result, scan.err
}

// A periodic or reconnect scan covers possible departures. An explicit
// operator scan also checks for returns. A pending employee check survives both.
type dingTalkScan struct {
	organization, provider, after string
	gap, includeDeparted          bool
	start                         string
	wrapped                       bool
	stream                        bool
	result                        DingTalkReconciliation
	report                        SynchronizationReport
	err                           error
}

func (directory *DingTalkDirectory) nextPage(ctx context.Context, scan *dingTalkScan) bool {
	more, err := directory.dingTalkPage(ctx, scan)
	scan.err = err
	if directory.background != nil && !scan.stream && (scan.after != "" || scan.wrapped) && !more {
		// Rotate after a failed lookup so an unavailable employee cannot
		// keep later bindings out of every periodic pass.
		source := directory.background.source(scan.provider)
		if err != nil {
			source.resume = scan.after
		} else {
			source.resume = ""
		}
	}
	if err != nil {
		return false
	}
	if !more && (scan.result.Unavailable > 0 || scan.result.Conflicts > 0) {
		scan.err = ErrSynchronizationIncomplete
	}
	return more
}

func (directory *DingTalkDirectory) dingTalkPage(ctx context.Context, scan *dingTalkScan) (bool, error) {
	result := &scan.result
	if scan.after == "" && !scan.stream && !scan.wrapped {
		err := directory.background.check(ctx, scan.provider, func(call context.Context) error {
			app, err := directory.applications.SynchronizeSource(call, scan.organization, scan.provider)
			result.Application = app
			return err
		})
		if err != nil || !result.Application.Enabled || result.Application.AuthorizationStatus == "revoked" {
			return false, err
		}
		scan.provider = result.Application.ProviderID
		if directory.background != nil {
			scan.start = directory.background.source(scan.provider).resume
			scan.after = scan.start
		}
	}
	credentials, ids, err := directory.readPage(ctx, scan)
	if err != nil {
		return false, err
	}
	app := result.Application
	for _, key := range ids {
		id := key.String()
		var departed bool
		err := directory.background.check(ctx, app.ProviderID, func(call context.Context) error {
			result.Checked++
			var checkErr error
			departed, checkErr = directory.reconcileMember(call, credentials, id, scan)
			return checkErr
		})
		switch {
		case ctx.Err() != nil:
			return false, ctx.Err()
		case errors.Is(err, dingtalk.ErrAuthorizationDenied):
			current, inspectErr := directory.applications.InspectSource(ctx, scan.organization, app.ProviderID)
			if inspectErr != nil {
				return false, inspectErr
			}
			result.Application = current
			if current.AuthorizationStatus != "revoked" {
				return false, ErrConflict
			}
			return false, nil
		case errors.Is(err, ErrProviderUnavailable):
			scan.report.record(err, "upstream_unavailable")
			result.Unavailable++
		case errors.Is(err, ErrConflict) || errors.Is(err, ErrIneligible):
			scan.report.record(err, "stale_state")
			result.Conflicts++
		case err != nil:
			return false, err
		case departed:
			result.Departed++
		default:
			result.Present++
		}
		scan.after = id
	}
	if len(ids) < sourcePageSize && scan.start != "" && !scan.wrapped {
		scan.wrapped = true
		scan.after = ""
		return true, nil
	}
	return len(ids) == sourcePageSize, nil
}

// Bound page reads across simultaneous reconnects. Release the slot
// before waiting for provider quota or starting a membership check.
func (directory *DingTalkDirectory) readPage(ctx context.Context, scan *dingTalkScan) (DingTalkCredentials, []MemberID, error) {
	if err := directory.background.acquire(ctx); err != nil {
		return DingTalkCredentials{}, nil, err
	}
	defer directory.background.release()
	result := &scan.result
	credentials, err := directory.applications.loadSource(ctx, scan.organization, scan.provider)
	if err != nil {
		return DingTalkCredentials{}, nil, err
	}
	if scan.stream && scan.after == "" {
		result.Application = credentials.DingTalkApplication
	}
	app := result.Application
	if !credentials.Enabled || credentials.AuthorizationStatus != "active" || credentials.Revision != app.Revision || credentials.lastRevocationRevision != app.lastRevocationRevision || (!scan.stream && credentials.AuthorizationRevision != app.AuthorizationRevision) {
		return DingTalkCredentials{}, nil, ErrConflict
	}
	var upper string
	if scan.wrapped {
		upper = scan.start
	}

	rows, err := directory.applications.store.pool.Query(ctx, `SELECT i.member_id FROM dingtalk_identities i
 JOIN member_auth_factor_bindings b ON b.member_id=i.member_id AND b.provider_id=i.provider_id AND b.factor_type='dingtalk' AND b.status='active'
 WHERE i.provider_id=$1 AND i.member_id>COALESCE($2,'00000000-0000-0000-0000-000000000000'::uuid)
 AND ($5::uuid IS NULL OR i.member_id<=$5)
 AND ($6 OR i.pending_directory_check OR ($3 AND NOT b.employment_departed))
 ORDER BY i.member_id LIMIT $4`, app.ProviderID, OptionalKey[Member](scan.after), !scan.stream || scan.gap, sourcePageSize, OptionalKey[Member](upper), scan.includeDeparted)
	if err != nil {
		return DingTalkCredentials{}, nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[MemberID])
	return credentials, ids, err
}

func (directory *DingTalkDirectory) reconcileMember(ctx context.Context, app DingTalkCredentials, memberID string, scan *dingTalkScan) (bool, error) {
	snapshot, err := readDirectorySnapshot(ctx, directory.applications.store.pool, app.OrganizationID, memberID)
	if err != nil {
		return false, err
	}
	// A departure can be committed after the page was selected.
	if !scan.includeDeparted && !snapshot.pending && (snapshot.departed || scan.stream && !scan.gap) {
		return false, ErrConflict
	}
	fields := selectedFields(ctx, directory.applications.store.pool, app.ProviderID)
	if !snapshot.authoritative {
		fields = nil
	}
	member, departed, err := directory.applications.lookupEmployee(ctx, directory.provider, app, snapshot, fields)
	// An explicit check looks for a return. A missing mapping leaves the
	// existing departure intact and cannot resolve a pending event.
	if scan.includeDeparted && snapshot.departed && !snapshot.pending && errors.Is(err, errDingTalkMissingMapping) {
		return true, nil
	}
	if err != nil {
		directory.applications.store.profileReadFailure(ctx, snapshot.bindingID, fields, err)
		return false, err
	}
	// A background check can confirm only the mapping it started with.
	if !departed && member.UserID != snapshot.employeeID {
		return false, ErrConflict
	}
	return departed, directory.persistObservation(ctx, app, memberID, snapshot, member, departed, fields)
}

func (apps *DingTalkApplications) lookupEmployee(ctx context.Context, provider DingTalkDirectoryProvider, app DingTalkCredentials, snapshot directorySnapshot, fields *directory.Fields) (dingtalk.Member, bool, error) {
	if snapshot.applicationRevision != app.Revision || snapshot.authorizationRevision != app.AuthorizationRevision || snapshot.providerID != app.ProviderID || snapshot.factorProviderID != app.ProviderID || snapshot.bindingID == "" || snapshot.factorStatus != "active" || snapshot.unionID == "" || snapshot.employeeID == "" {
		return dingtalk.Member{}, false, ErrConflict
	}
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	subject := dingtalk.Subject{UnionID: snapshot.unionID, UserID: snapshot.employeeID, ConfirmedAt: snapshot.confirmedAt}
	member, err := provider.VerifyMember(check, app.CorpID, app.ClientID, app.Secret, subject, fields)
	cancel()
	if errors.Is(err, dingtalk.ErrAuthorizationDenied) {
		if _, recordErr := apps.recordAuthorization(ctx, app.DingTalkApplication, snapshot.organizationRevision, "revoked"); recordErr != nil {
			return dingtalk.Member{}, false, recordErr
		}
		return dingtalk.Member{}, false, dingtalk.ErrAuthorizationDenied
	}
	departed := errors.Is(err, dingtalk.ErrNotMember)
	if errors.Is(err, dingtalk.ErrIdentityConflict) {
		return dingtalk.Member{}, false, ErrConflict
	}
	if dingtalk.IsMissingMapping(err) {
		return dingtalk.Member{}, false, errDingTalkMissingMapping
	}
	if err != nil && !departed {
		return dingtalk.Member{}, false, unavailableProvider(err)
	}
	if !departed && (member.UnionID != snapshot.unionID || member.UserID == "") {
		return dingtalk.Member{}, false, ErrConflict
	}
	return member, departed, nil
}

func (directory *DingTalkDirectory) persistObservation(ctx context.Context, app DingTalkCredentials, memberID string, snapshot directorySnapshot, member dingtalk.Member, departed bool, fields *directory.Fields) error {
	observedAt := directory.now()
	return pgx.BeginFunc(ctx, directory.applications.store.pool, func(tx pgx.Tx) error {
		if departed {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
		}
		// Keep the admission lock order. Provider I/O has already completed.
		for _, lock := range []struct {
			query string
			id    any
		}{
			{"SELECT id FROM organizations WHERE id=$1 FOR UPDATE", ParseKey[Organization](app.OrganizationID)},
			{"SELECT provider_id FROM dingtalk_applications WHERE provider_id=$1 FOR UPDATE", app.ProviderID},
			{"SELECT member_id FROM dingtalk_identities WHERE member_id=$1 FOR UPDATE", ParseKey[Member](memberID)},
			{"SELECT id FROM authentication_factors WHERE id=$1 FOR UPDATE", ParseKey[Factor](snapshot.factorID)},
			{"SELECT id::text FROM member_auth_factor_bindings WHERE id=$1 FOR UPDATE", snapshot.bindingID},
			{"SELECT id FROM members WHERE id=$1 FOR UPDATE", ParseKey[Member](memberID)},
		} {
			var id string
			if err := tx.QueryRow(ctx, lock.query, lock.id).Scan(&id); err != nil {
				// A binding release can remove the mapping during the directory call.
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrConflict
				}
				return storageError(err)
			}
		}
		current, err := readDirectorySnapshot(ctx, tx, app.OrganizationID, memberID)
		if err != nil {
			return err
		}
		if current.directoryEligibility != snapshot.directoryEligibility || !observedAt.Add(time.Minute).After(directory.now()) {
			return ErrConflict
		}
		if departed && current != snapshot {
			return ErrConflict
		}
		if current.employmentRevision != snapshot.employmentRevision {
			// A concurrent check already confirmed presence. Keep its newer evidence.
			return nil
		}
		if err := recordEmployment(ctx, tx, snapshot.bindingID, observedAt, departed, false); err != nil {
			return err
		}
		if snapshot.pending {
			if _, err := tx.Exec(ctx, "UPDATE dingtalk_identities SET pending_directory_check=false WHERE member_id=$1 AND provider_id=$2", keyOf[Member](memberID), app.ProviderID); err != nil {
				return err
			}
		}
		if departed {
			return invalidateDingTalkVerifications(ctx, tx, app.ProviderID, []string{snapshot.employeeID})
		}
		if err := recordDingTalkPresence(ctx, tx, memberID, app.ProviderID, snapshot.employeeID, member, observedAt); err != nil {
			return err
		}
		return applyDirectoryProfile(ctx, tx, snapshot.bindingID, fields)
	})
}

// The organization lock excludes new departures while we check both UserIDs.
func dingTalkDepartureSince(ctx context.Context, tx pgx.Tx, app DingTalkApplication, previous, current string) (bool, error) {
	var interrupted bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM dingtalk_provisioning_guards
 WHERE provider_id=$1 AND external_member_id IN ($2,$3) AND departure_revision>$4)`,
		app.ProviderID, previous, current, app.directoryRevision).Scan(&interrupted)
	return interrupted, err
}

func recordDingTalkPresence(ctx context.Context, tx pgx.Tx, memberID, providerID, previous string, member dingtalk.Member, observedAt time.Time) error {
	if previous != member.UserID {
		// Keep the interruption visible to older proofs for the same UnionID.
		_, err := tx.Exec(ctx, `INSERT INTO dingtalk_provisioning_guards AS g(provider_id,external_member_id,departure_revision,expires_at)
 SELECT provider_id,$3,departure_revision,expires_at FROM dingtalk_provisioning_guards
 WHERE provider_id=$1 AND external_member_id=$2 AND departure_revision>0 AND expires_at>clock_timestamp()
 ON CONFLICT (provider_id,external_member_id) DO UPDATE SET
 departure_revision=greatest(g.departure_revision,excluded.departure_revision),
 expires_at=greatest(g.expires_at,excluded.expires_at)`, providerID, previous, member.UserID)
		if err != nil {
			return err
		}
	}
	var err error
	var departments []byte
	if member.DepartmentIDs != nil {
		departments, err = json.Marshal(member.DepartmentIDs)
		if err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, "UPDATE dingtalk_identities SET external_member_id=$2,department_ids=COALESCE($3::jsonb,department_ids),verified_at=$4 WHERE member_id=$1", keyOf[Member](memberID), member.UserID, departments, observedAt)
	return storageError(err)
}
