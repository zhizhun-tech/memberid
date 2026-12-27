package identity

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

var ErrSynchronizationIncomplete = errors.New("DingTalk directory synchronization incomplete")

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
	scan := dingTalkScan{organization: organizationID, provider: providerID}
	for directory.nextPage(ctx, &scan) {
	}
	return scan.result, scan.err
}

// One cursor per source. A nil target list covers an unknown gap or a
// periodic scan. A Stream change carries only affected bindings.
type dingTalkScan struct {
	organization, provider, after string
	targets                       []string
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
			departed, checkErr = directory.reconcileMember(call, credentials, id)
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
 AND ($3::text[] IS NULL OR b.id=ANY($3::text[]::uuid[]))
 ORDER BY i.member_id LIMIT $4`, app.ProviderID, OptionalKey[Member](scan.after), scan.targets, sourcePageSize, OptionalKey[Member](upper))
	if err != nil {
		return DingTalkCredentials{}, nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[MemberID])
	return credentials, ids, err
}

func (directory *DingTalkDirectory) reconcileMember(ctx context.Context, app DingTalkCredentials, memberID string) (bool, error) {
	snapshot, err := readDirectorySnapshot(ctx, directory.applications.store.pool, app.OrganizationID, memberID)
	if err != nil {
		return false, err
	}
	if snapshot.applicationRevision != app.Revision || snapshot.authorizationRevision != app.AuthorizationRevision || snapshot.providerID != app.ProviderID || snapshot.factorProviderID != app.ProviderID || snapshot.bindingID == "" || snapshot.factorStatus != "active" || snapshot.unionID == "" || snapshot.employeeID == "" {
		return false, ErrConflict
	}
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	member, err := directory.provider.VerifyMember(check, app.CorpID, app.ClientID, app.Secret, snapshot.unionID, nil)
	cancel()
	if errors.Is(err, dingtalk.ErrAuthorizationDenied) {
		if _, recordErr := directory.applications.recordAuthorization(ctx, app.DingTalkApplication, snapshot.organizationRevision, "revoked"); recordErr != nil {
			return false, recordErr
		}
		return false, dingtalk.ErrAuthorizationDenied
	}
	departed := errors.Is(err, dingtalk.ErrNotMember)
	if errors.Is(err, dingtalk.ErrIdentityConflict) {
		return false, ErrConflict
	}
	if err != nil && !departed {
		return false, unavailableProvider(err)
	}
	if !departed && (member.UnionID != snapshot.unionID || member.UserID != snapshot.employeeID) {
		return false, ErrConflict
	}
	return departed, directory.persistObservation(ctx, app, memberID, snapshot, member, departed)
}

func (directory *DingTalkDirectory) persistObservation(ctx context.Context, app DingTalkCredentials, memberID string, snapshot directorySnapshot, member dingtalk.Member, departed bool) error {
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
		if departed {
			// An in-flight sign-in does not know its binding until provider I/O
			// completes. Fence those proofs just as an accepted leave event does.
			_, err = tx.Exec(ctx, "UPDATE dingtalk_applications SET directory_revision=directory_revision+1 WHERE provider_id=$1", app.ProviderID)
			return err
		}
		var departments []byte
		if member.DepartmentIDs != nil {
			departments, err = json.Marshal(member.DepartmentIDs)
			if err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "UPDATE dingtalk_identities SET department_ids=COALESCE($2::jsonb,department_ids),verified_at=$3 WHERE member_id=$1", keyOf[Member](memberID), departments, observedAt)
		return err
	})
}
