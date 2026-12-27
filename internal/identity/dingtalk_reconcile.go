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
	return directory.reconcileSource(ctx, organizationID, providerID, nil)
}

func (directory *DingTalkDirectory) reconcileSource(ctx context.Context, organizationID, providerID string, members *SynchronizationReport) (DingTalkReconciliation, error) {
	var result DingTalkReconciliation
	app, err := directory.applications.SynchronizeSource(ctx, organizationID, providerID)
	if err != nil {
		return result, err
	}
	result.Application = app
	if !app.Enabled || app.AuthorizationStatus == "revoked" {
		return result, nil
	}
	credentials, err := directory.applications.loadSource(ctx, organizationID, app.ProviderID)
	if err != nil {
		return result, err
	}
	if credentials.Revision != app.Revision || credentials.AuthorizationRevision != app.AuthorizationRevision {
		return result, ErrConflict
	}
	after := ""
	for {
		rows, err := directory.applications.store.pool.Query(ctx, `SELECT i.member_id FROM dingtalk_identities i
 JOIN member_auth_factor_bindings b ON b.member_id=i.member_id AND b.factor_type='dingtalk' AND b.status='active'
 WHERE i.provider_id=$1 AND i.member_id>COALESCE($2,'00000000-0000-0000-0000-000000000000'::uuid) ORDER BY i.member_id LIMIT 100`, app.ProviderID, OptionalKey[Member](after))
		if err != nil {
			return result, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[MemberID])
		if err != nil {
			return result, err
		}
		if len(ids) == 0 {
			break
		}
		for _, key := range ids {
			id := key.String()
			result.Checked++
			departed, err := directory.reconcileMember(ctx, credentials, id)
			switch {
			case ctx.Err() != nil:
				return result, ctx.Err()
			case errors.Is(err, dingtalk.ErrAuthorizationDenied):
				current, inspectErr := directory.applications.InspectSource(ctx, organizationID, app.ProviderID)
				if inspectErr != nil {
					return result, inspectErr
				}
				result.Application = current
				if current.AuthorizationStatus != "revoked" {
					return result, ErrConflict
				}
				return result, nil
			case errors.Is(err, ErrProviderUnavailable):
				members.record(err, "upstream_unavailable")
				result.Unavailable++
			case errors.Is(err, ErrConflict) || errors.Is(err, ErrIneligible):
				members.record(err, "stale_state")
				result.Conflicts++
			case err != nil:
				return result, err
			case departed:
				result.Departed++
			default:
				result.Present++
			}
			after = id
		}
	}
	if result.Unavailable > 0 || result.Conflicts > 0 {
		return result, ErrSynchronizationIncomplete
	}
	return result, nil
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
