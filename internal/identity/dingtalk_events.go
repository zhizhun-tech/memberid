package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

// acceptDirectoryEvent runs only for a configured outbound provider stream. It
// commits both the replay receipt and a departure before the stream acknowledges.
func (directory *DingTalkDirectory) acceptDirectoryEvent(ctx context.Context, stream DingTalkApplication, event dingtalk.DirectoryEvent) error {
	return directory.commitDirectoryEvent(ctx, stream, event, nil)
}

func (directory *DingTalkDirectory) commitDirectoryEvent(ctx context.Context, stream DingTalkApplication, event dingtalk.DirectoryEvent, changed *[]string) error {
	if !validText(event.ID, 512) || event.CorpID != stream.CorpID || event.BornTime <= 0 || event.BornTime > directory.now().Add(5*time.Minute).UnixMilli() || len(event.UserIDs) == 0 || len(event.UserIDs) > 1000 {
		return ErrInvalid
	}
	switch event.Type {
	case "user_add_org", "user_modify_org", "user_leave_org":
	default:
		return ErrInvalid
	}
	ids := slices.Clone(event.UserIDs)
	for _, id := range ids {
		if !validText(id, 512) {
			return ErrInvalid
		}
	}
	slices.Sort(ids)
	event.UserIDs = slices.Compact(ids)
	canonical, _ := json.Marshal(event)
	digest := sha256.Sum256(canonical)
	return pgx.BeginFunc(ctx, directory.applications.store.pool, func(tx pgx.Tx) error {
		if event.Type == "user_leave_org" {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
		}
		organization, err := readOrganization(tx.QueryRow(ctx, "SELECT "+organizationColumns()+" FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](stream.OrganizationID)))
		if err != nil {
			return err
		}
		if organization.Status != "enabled" || organization.lifecycleRevision != stream.organizationRevision {
			return ErrConflict
		}
		app, _, err := readApplication(tx.QueryRow(ctx, "SELECT "+applicationColumns+" FROM dingtalk_applications WHERE organization_id=$1 AND provider_id=$2 FOR UPDATE", keyOf[Organization](stream.OrganizationID), stream.ProviderID))
		if err != nil {
			return err
		}
		// Routine authorization observations do not replace an active connection.
		if !app.Enabled || app.AuthorizationStatus != "active" || app.Revision != stream.Revision || app.ProviderID != stream.ProviderID || app.CorpID != stream.CorpID || app.ClientID != stream.ClientID {
			return ErrConflict
		}
		inserted, err := tx.Exec(ctx, `INSERT INTO dingtalk_events(provider_id,event_id,event_hash) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, app.ProviderID, event.ID, digest[:])
		if err != nil {
			return err
		}
		if inserted.RowsAffected() == 0 {
			var previous []byte
			if err := tx.QueryRow(ctx, "SELECT event_hash FROM dingtalk_events WHERE provider_id=$1 AND event_id=$2", app.ProviderID, event.ID).Scan(&previous); err != nil {
				return err
			}
			if !bytes.Equal(previous, digest[:]) {
				return ErrConflict
			}
			return nil
		}
		departed := event.Type == "user_leave_org"
		if departed {
			err = invalidateDingTalkVerifications(ctx, tx, app.ProviderID, event.UserIDs)
		} else {
			// A profile change requires a fresh provisioning read, but does
			// not interrupt employment or erase an earlier departure.
			_, err = tx.Exec(ctx, `UPDATE dingtalk_provisioning_guards SET verification_id=gen_random_uuid()
 WHERE provider_id=$1 AND external_member_id=ANY($2)`, app.ProviderID, event.UserIDs)
		}
		if err != nil {
			return err
		}
		// Provider time orders provider events only. Equal-time departure wins;
		// a later positive event still needs an independent fresh directory check.
		rows, err := tx.Query(ctx, `UPDATE dingtalk_identities i SET last_event_time=$3,last_event_departure=$4
   FROM member_auth_factor_bindings b,authentication_factors f
   WHERE i.provider_id=$1 AND i.external_member_id=ANY($2) AND b.member_id=i.member_id
   AND b.factor_type='dingtalk' AND b.status='active' AND f.id=b.authentication_factor_id
   AND f.provider_id=$5 AND f.subject=i.union_id
   AND (i.last_event_time<$3 OR (i.last_event_time=$3 AND $4 AND NOT i.last_event_departure))
   RETURNING b.id::text`, app.ProviderID, event.UserIDs, event.BornTime, departed, app.ProviderID)
		if err != nil {
			return err
		}
		bindings, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if changed != nil && !departed {
			*changed = bindings
		}
		for _, binding := range bindings {
			if departed {
				if err := recordEmployment(ctx, tx, binding, directory.now(), true, false); err != nil {
					return err
				}
			} else if _, err := tx.Exec(ctx, `UPDATE members SET eligibility_revision=eligibility_revision+1
 WHERE id=(SELECT member_id FROM member_auth_factor_bindings WHERE id=$1)`, binding); err != nil {
				return err
			}
		}
		return nil
	})
}

const dingTalkGuardLifetime = 6 * time.Minute

// The employee is unknown when a sign-in starts. Record the revision assigned
// under the source lock, including for employees without a local identity.
// A poll may have loaded the source several revisions earlier.
func invalidateDingTalkVerifications(ctx context.Context, tx pgx.Tx, providerID string, employees []string) error {
	_, err := tx.Exec(ctx, `WITH changed AS (
 UPDATE dingtalk_applications SET directory_revision=directory_revision+1 WHERE provider_id=$1
 RETURNING provider_id,directory_revision
 )
 INSERT INTO dingtalk_provisioning_guards(provider_id,external_member_id,departure_revision,expires_at)
 SELECT provider_id,id,directory_revision,clock_timestamp()+$3::interval
 FROM changed CROSS JOIN unnest($2::text[]) AS id
 ON CONFLICT (provider_id,external_member_id) DO UPDATE SET departure_revision=excluded.departure_revision,
 verification_id=excluded.verification_id,expires_at=excluded.expires_at`, providerID, employees, dingTalkGuardLifetime)
	return err
}
