package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

// Both transports commit the receipt and its effects before acknowledging.
func (directory *DingTalkDirectory) acceptDirectoryEvent(ctx context.Context, stream DingTalkApplication, event dingtalk.DirectoryEvent) error {
	return directory.commitDirectoryEvent(ctx, stream, event, nil)
}

func (directory *DingTalkDirectory) commitDirectoryEvent(ctx context.Context, stream DingTalkApplication, event dingtalk.DirectoryEvent, changed *bool) error {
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
	var checks map[string]departureCheck
	if event.Type == "user_leave_org" {
		var err error
		checks, err = directory.checkDelayedDeparture(ctx, stream, event)
		if err != nil {
			return err
		}
	}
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
		if stream.callbackRevision > 0 {
			var revision int64
			if err := tx.QueryRow(ctx, "SELECT callback_revision FROM dingtalk_applications WHERE provider_id=$1", app.ProviderID).Scan(&revision); err != nil {
				return err
			}
			if revision != stream.callbackRevision {
				return ErrConflict
			}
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
		// Provider time orders provider events only. Equal-time departure wins;
		// a later positive event still needs an independent fresh directory check.
		rows, err := tx.Query(ctx, `UPDATE dingtalk_identities i SET last_event_time=$3,last_event_departure=$4,pending_directory_check=NOT $4
   FROM member_auth_factor_bindings b,authentication_factors f
   WHERE i.provider_id=$1 AND i.external_member_id=ANY($2) AND b.member_id=i.member_id
   AND b.factor_type='dingtalk' AND b.status='active' AND f.id=b.authentication_factor_id
   AND f.provider_id=$5 AND f.subject=i.union_id
   AND (i.last_event_time<$3 OR (i.last_event_time=$3 AND $4 AND NOT i.last_event_departure))
   RETURNING b.id::text, i.external_member_id, b.employment_revision, COALESCE(b.employment_confirmed_at>=$6,false)`, app.ProviderID, event.UserIDs, event.BornTime, departed, app.ProviderID, time.UnixMilli(event.BornTime+1))
		if err != nil {
			return err
		}
		type target struct {
			Binding, Employee string
			Revision          int64
			Newer             bool
		}
		bindings, err := pgx.CollectRows(rows, pgx.RowToStructByPos[target])
		if err != nil {
			return err
		}
		if changed != nil && !departed {
			*changed = len(bindings) > 0
		}
		// Keep the first-admission guard for unknown employees. A superseded
		// notification or confirmed presence must not interrupt a valid sign-in.
		var affected []string
		if len(bindings) != len(event.UserIDs) {
			unknown, err := tx.Query(ctx, `SELECT id FROM unnest($2::text[]) AS id
 WHERE NOT EXISTS (SELECT FROM dingtalk_identities WHERE provider_id=$1 AND external_member_id=id)`, app.ProviderID, event.UserIDs)
			if err != nil {
				return err
			}
			affected, err = pgx.CollectRows(unknown, pgx.RowTo[string])
			if err != nil {
				return err
			}
		}
		for _, b := range bindings {
			if departed {
				if b.Newer {
					check, ok := checks[b.Binding]
					// Redeliver against the new observation if the check raced a return.
					if !ok || check.Revision != b.Revision {
						return ErrConflict
					}
					if check.present {
						if err := recordEmployment(ctx, tx, b.Binding, directory.now(), false, false); err != nil {
							return err
						}
						continue
					}
				}
				if err := recordEmployment(ctx, tx, b.Binding, directory.now(), true, false); err != nil {
					return err
				}
			} else if _, err := tx.Exec(ctx, `UPDATE members SET eligibility_revision=eligibility_revision+1
 WHERE id=(SELECT member_id FROM member_auth_factor_bindings WHERE id=$1)`, b.Binding); err != nil {
				return err
			}
			affected = append(affected, b.Employee)
		}
		if len(affected) == 0 {
			return nil
		}
		if departed {
			return invalidateDingTalkVerifications(ctx, tx, app.ProviderID, affected)
		}
		_, err = tx.Exec(ctx, `UPDATE dingtalk_provisioning_guards SET verification_id=gen_random_uuid()
 WHERE provider_id=$1 AND external_member_id=ANY($2)`, app.ProviderID, affected)
		return err
	})
}

type departureCheck struct {
	Binding, UnionID, Employee string
	Revision                   int64
	present                    bool
}

// A more recent confirmation can indicate a return. Only a fresh match
// overrides the notice. Do no network I/O under the event transaction's locks.
func (directory *DingTalkDirectory) checkDelayedDeparture(ctx context.Context, app DingTalkApplication, event dingtalk.DirectoryEvent) (map[string]departureCheck, error) {
	rows, err := directory.applications.store.pool.Query(ctx, `SELECT b.id::text,i.union_id,i.external_member_id,b.employment_revision
 FROM dingtalk_identities i JOIN member_auth_factor_bindings b ON b.member_id=i.member_id AND b.provider_id=i.provider_id
 WHERE i.provider_id=$1 AND i.external_member_id=ANY($2) AND b.status='active'
 AND b.employment_confirmed_at>=$3 AND (i.last_event_time<$4 OR (i.last_event_time=$4 AND NOT i.last_event_departure))
 AND NOT EXISTS (SELECT FROM dingtalk_events WHERE provider_id=$1 AND event_id=$5)`, app.ProviderID, event.UserIDs, time.UnixMilli(event.BornTime+1), event.BornTime, event.ID)
	if err != nil {
		return nil, err
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (departureCheck, error) {
		var c departureCheck
		err := row.Scan(&c.Binding, &c.UnionID, &c.Employee, &c.Revision)
		return c, err
	})
	if err != nil || len(candidates) == 0 {
		return nil, err
	}
	credentials, err := directory.applications.loadSource(ctx, app.OrganizationID, app.ProviderID)
	if err != nil {
		return nil, err
	}
	if !credentials.Enabled || credentials.AuthorizationStatus != "active" || credentials.Revision != app.Revision {
		return nil, ErrConflict
	}
	// A batch shares a deadline. An inconclusive or timed-out check leaves
	// the trusted departure in force. Reserve time to persist it and reply.
	budget := 700 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)-350*time.Millisecond)
	}
	lookup, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	checks := make(map[string]departureCheck, len(candidates))
	var unresolved int
	for _, c := range candidates {
		var member dingtalk.Member
		err := directory.events.check(lookup, app.ProviderID, func(call context.Context) error {
			var err error
			member, err = directory.provider.VerifyMember(call, app.CorpID, app.ClientID, credentials.Secret, dingtalk.Subject{UnionID: c.UnionID}, nil)
			return err
		})
		c.present = err == nil && lookup.Err() == nil && member.UnionID == c.UnionID && member.UserID == c.Employee
		if !c.present && !errors.Is(err, dingtalk.ErrNotMember) {
			unresolved++
		}
		checks[c.Binding] = c
	}
	if unresolved > 0 {
		slog.Warn("Directory departure check inconclusive", "provider", "dingtalk", "unresolved", unresolved, "timeout", errors.Is(lookup.Err(), context.DeadlineExceeded))
	}
	return checks, nil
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
