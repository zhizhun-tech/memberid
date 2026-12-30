package identity

import (
	"context"
	"errors"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authorization"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

type SyncProblem struct {
	Field  string `json:"field"`
	Source string `json:"source"`
	Reason string `json:"reason"`
}

type MemberSync struct {
	MemberID        string        `json:"memberId"`
	DisplayName     string        `json:"displayName"`
	ProviderID      string        `json:"providerId,omitempty"`
	ProviderName    string        `json:"providerName,omitempty"`
	BindingID       string        `json:"bindingId,omitempty"`
	MappingRevision int64         `json:"mappingRevision"`
	UsernameSource  string        `json:"usernameSource"`
	MissingUsername bool          `json:"missingUsername"`
	Ready           bool          `json:"ready"`
	Problems        []SyncProblem `json:"problems"`
}

type SyncRequest struct {
	Action          string `json:"action"`
	BindingID       string `json:"bindingId"`
	MappingRevision int64  `json:"mappingRevision"`
	UsernameSource  string `json:"usernameSource"`
}

type SyncResult struct {
	Outcome string `json:"outcome"`
}

// Build the review from the current binding, not from historical failures.
// Only rows with work for an administrator consume a page slot.
const syncSources = ` FROM members m
 LEFT JOIN member_auth_factor_bindings b ON b.id=m.authority_binding_id AND b.member_id=m.id AND b.organization_id=m.organization_id
 AND m.authority_kind='external' AND b.status='active'
 LEFT JOIN (
 SELECT provider_id,organization_id,display_name,enabled,authorization_status,username_source,revision,authorization_revision FROM dingtalk_applications
 UNION ALL
 SELECT provider_id,organization_id,display_name,enabled,authorization_status,username_source,revision,authorization_revision FROM feishu_applications
 ) a ON a.provider_id=b.provider_id AND a.organization_id=m.organization_id
 LEFT JOIN directory_profile_mappings p ON p.provider_id=a.provider_id `

const missingLogin = `NOT EXISTS(SELECT FROM member_auth_factor_bindings u WHERE u.member_id=m.id AND u.organization_id=m.organization_id AND u.factor_type='password')`
const syncReady = `coalesce(a.enabled AND a.authorization_status='active' AND NOT b.employment_departed,false)`

func (s *ManagementService) DirectorySync(ctx context.Context, p Principal, org, after string) (Page[MemberSync], error) {
	page := Page[MemberSync]{Items: []MemberSync{}}
	cursor, ok := directoryCursor[Member](after, 50)
	if !ok || !ValidID(org, OrganizationKind) {
		return page, ErrInvalid
	}
	if err := s.store.authorizeManagementRead(ctx, p, membersResource.require(actionList, org), providersResource.require(actionList, org)); err != nil {
		return page, err
	}
	rows, err := s.store.pool.Query(ctx, `SELECT m.id::text,m.display_name,coalesce(a.provider_id::text,''),coalesce(a.display_name,''),
 coalesce(b.id::text,''),coalesce(p.revision,0),coalesce(a.username_source,'none'),`+missingLogin+`,`+syncReady+`,coalesce(issues.items,'[]'::jsonb)`+syncSources+`
 LEFT JOIN member_emails e ON e.member_id=m.id AND e.organization_id=m.organization_id
 LEFT JOIN member_work_profiles w ON w.member_id=m.id AND w.organization_id=m.organization_id
 LEFT JOIN LATERAL (
 SELECT jsonb_agg(jsonb_build_object('field',f.key,'source',f.source,'reason',
 CASE WHEN NOT (`+syncReady+`) THEN 'source_unavailable'
 WHEN c.status='synced' THEN 'empty' ELSE coalesce(nullif(c.failure_reason,''),c.status,'pending') END) ORDER BY f.key) items
 FROM (VALUES ('email',p.email_source,coalesce(e.address,'')=''),
 ('displayName',p.display_name_source,false),
 ('employeeId','employeeId',coalesce(w.employee_id,'')=''),
 ('department','department',coalesce(w.department,'')=''),
 ('jobTitle','jobTitle',coalesce(w.job_title,'')=''),
 ('employeeHireDate','employeeHireDate',w.employee_hire_date IS NULL)) f(key,source,empty)
 LEFT JOIN directory_profile_checks c ON c.binding_id=b.id AND c.mapping_revision=p.revision AND c.field=f.key
 WHERE (CASE WHEN f.key IN ('email','displayName') THEN f.source<>'none' ELSE f.key=ANY(p.work_fields) END)
 AND (c.status IS DISTINCT FROM 'synced' OR f.empty OR NOT (`+syncReady+`))
 ) issues ON true
 WHERE m.organization_id=$1 AND ($2::uuid IS NULL OR m.id>$2) AND NOT m.external_departure
 AND (issues.items IS NOT NULL OR `+missingLogin+`) ORDER BY m.id LIMIT 51`, ParseKey[Organization](org), cursor)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(page.Items) == 50 {
			page.NextAfter = page.Items[49].MemberID
			break
		}
		var item MemberSync
		if err := rows.Scan(&item.MemberID, &item.DisplayName, &item.ProviderID, &item.ProviderName, &item.BindingID, &item.MappingRevision, &item.UsernameSource, &item.MissingUsername, &item.Ready, &item.Problems); err != nil {
			return page, err
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}

type syncTarget struct {
	binding, provider, kind, rule              string
	revision, config, authorization, departure int64
	missing                                    bool
}

func currentSyncTarget(ctx context.Context, db queryer, org, id string) (syncTarget, error) {
	var target syncTarget
	err := db.QueryRow(ctx, `SELECT b.id::text,b.provider_id::text,b.factor_type,a.username_source,coalesce(p.revision,0),
 a.revision,a.authorization_revision,b.last_departure_revision,`+missingLogin+syncSources+`
 WHERE m.organization_id=$1 AND m.id=$2 AND NOT m.external_departure AND `+syncReady, org, id).Scan(&target.binding, &target.provider, &target.kind, &target.rule, &target.revision, &target.config, &target.authorization, &target.departure, &target.missing)
	if errors.Is(err, pgx.ErrNoRows) {
		return target, ErrConflict
	}
	return target, err
}

func (s *ManagementService) RecoverDirectorySync(ctx context.Context, p Principal, org, id string, in SyncRequest) (SyncResult, error) {
	var result SyncResult
	if !p.management() || org == s.store.systemOrganizationID {
		return result, ErrForbidden
	}
	if !ValidID(org, OrganizationKind) || !ValidID(id, MemberKind) || !ParseKey[Binding](in.BindingID).Valid() || in.MappingRevision < 0 {
		return result, ErrInvalid
	}
	req := []authorization.Requirement{providersResource.require(actionList, org), memberResource.require(actionGet, org, id)}
	switch in.Action {
	case "fillUsername":
		req = append(req, memberLoginNameResource.require(actionCreate, org, id))
	case "retryProfile":
		req = append(req, memberResource.require(actionUpdate, org, id), memberEmailResource.require(actionUpdate, org, id), memberWorkProfileResource.require(actionUpdate, org, id))
	default:
		return result, ErrInvalid
	}
	if err := s.store.authorizeManagementRead(ctx, p, req...); err != nil {
		return result, err
	}
	before, err := currentSyncTarget(ctx, s.store.pool, org, id)
	if err != nil {
		return result, err
	}
	if in.BindingID != before.binding {
		return result, ErrConflict
	}
	var fields directory.Fields
	if in.Action == "fillUsername" {
		if !before.missing || before.rule == "none" || before.rule != in.UsernameSource {
			return result, ErrConflict
		}
		fields.Source = before.rule
	} else {
		fields = directoryFields(ctx, s.store.pool, before.provider, "")
		if fields.Revision == 0 || fields.Revision != in.MappingRevision || fields.Revision != before.revision {
			return result, ErrConflict
		}
	}
	// No database lock is held during the provider request. Profile recovery
	// cannot renew employment evidence, reactivate a Member or change a binding.
	if err = s.readRecoveryFields(ctx, org, id, before, &fields); err != nil {
		if errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) {
			return result, ErrConflict
		}
		s.store.profileReadFailure(ctx, before.binding, &fields, err)
		return result, unavailableProvider(err)
	}
	err = pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, req...); err != nil {
			return err
		}
		if err := lockProfileMember(ctx, tx, org, id); err != nil {
			return err
		}
		now, err := currentSyncTarget(ctx, tx, org, id)
		if err != nil {
			return err
		}
		if now != before {
			return ErrConflict
		}
		if in.Action == "fillUsername" {
			name, err := (Provider{UsernameSource: now.rule}).previewUsername(ctx, tx, org, fields.Value)
			if err != nil {
				return err
			}
			if name.Reason != "" {
				result.Outcome = name.Reason
				return nil
			}
			if err := assignMemberLoginName(ctx, tx, p, org, id, name.Username); err != nil {
				return err
			}
			result.Outcome = "assigned"
			return nil
		}
		if err := applyDirectoryProfile(ctx, tx, before.binding, &fields); err != nil {
			return err
		}
		result.Outcome = "retried"
		return managementEvent(ctx, tx, p, org, id, "member.profile.retry", map[string]any{"providerId": now.provider, "mappingRevision": now.revision}, nil)
	})
	return result, err
}

func (s *ManagementService) readRecoveryFields(ctx context.Context, org, id string, target syncTarget, fields *directory.Fields) error {
	switch target.kind {
	case "dingtalk":
		if s.dingTalk == nil {
			return ErrProviderUnavailable
		}
		provider, ok := s.dingTalk.checker.(DingTalkDirectoryProvider)
		if !ok {
			return ErrProviderUnavailable
		}
		snap, err := readDirectorySnapshot(ctx, s.store.pool, org, id)
		if err != nil {
			return err
		}
		if !snap.authoritative || snap.bindingID != target.binding || snap.departed {
			return ErrConflict
		}
		app, err := s.dingTalk.loadSource(ctx, org, target.provider)
		if err != nil {
			return err
		}
		employee, departed, err := s.dingTalk.lookupEmployee(ctx, provider, app, snap, fields)
		if err != nil {
			return err
		}
		if departed || employee.UserID != snap.employeeID {
			return ErrConflict
		}
	case "feishu":
		if s.feishu == nil {
			return ErrProviderUnavailable
		}
		snap, err := readFeishuMembership(ctx, s.store.pool, target.binding, false)
		if err != nil {
			return err
		}
		if snap.organizationID != org || snap.memberID != id || !snap.authoritative || snap.departed || snap.factorStatus != "active" {
			return ErrConflict
		}
		waiting, departed, err := s.feishu.lookupMembership(ctx, snap, fields)
		if err != nil {
			return err
		}
		if waiting != "" || departed {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	return nil
}

// An inconclusive read updates only the diagnostics for the current mapping.
// Keep the original error and the last usable values.
func (s *Store) profileReadFailure(ctx context.Context, binding string, fields *directory.Fields, cause error) {
	if fields == nil || fields.Revision == 0 || ctx.Err() != nil || errors.Is(cause, ErrConflict) {
		return
	}
	failed := directory.Fields{Revision: fields.Revision, Started: fields.Started, NameSource: fields.NameSource, EmailSource: fields.EmailSource, WorkFields: fields.WorkFields, FailureReason: synchronizationReason(cause, "upstream_unavailable")}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var member string
		err := tx.QueryRow(ctx, `SELECT id::text FROM members WHERE authority_binding_id=$1 FOR UPDATE`, binding).Scan(&member)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return applyDirectoryProfile(ctx, tx, binding, &failed)
	})
	if err != nil {
		slog.Warn("Could not record directory profile read failure")
	}
}
