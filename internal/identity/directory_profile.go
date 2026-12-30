package identity

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

// ProfileMapping has a separate revision so an edit cannot retire a sign-in.
type ProfileMapping struct {
	Revision    int64    `json:"revision"`
	Email       string   `json:"email"`
	DisplayName string   `json:"displayName,omitempty"`
	WorkFields  []string `json:"workFields,omitempty"`
}

// The provider edit holds the organization and application locks.
func configureMapping(ctx context.Context, tx pgx.Tx, id string, input *ProfileMapping) (before, after *ProfileMapping, err error) {
	saved := ProfileMapping{DisplayName: "none", WorkFields: []string{}}
	err = tx.QueryRow(ctx, "SELECT revision,email_source,display_name_source,work_fields FROM directory_profile_mappings WHERE provider_id=$1", id).Scan(&saved.Revision, &saved.Email, &saved.DisplayName, &saved.WorkFields)
	if err == nil {
		before = &saved
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, err
	}
	if input == nil {
		return before, before, nil
	}
	if input.Revision < 0 || input.Revision == math.MaxInt64 || (input.Email != "none" && input.Email != "email" && input.Email != "enterpriseEmail") {
		return nil, nil, ErrInvalid
	}
	if saved.Revision != input.Revision {
		return nil, nil, ErrConflict
	}
	next := *input
	if next.DisplayName == "" {
		next.DisplayName = saved.DisplayName
	}
	if next.DisplayName != "none" && next.DisplayName != "name" && next.DisplayName != "englishName" {
		return nil, nil, ErrInvalid
	}
	if next.WorkFields == nil {
		next.WorkFields = saved.WorkFields
	} else {
		next.WorkFields = slices.Clone(next.WorkFields)
		slices.Sort(next.WorkFields)
		for i, key := range next.WorkFields {
			if !slices.Contains(directory.WorkKeys(), key) || i > 0 && next.WorkFields[i-1] == key {
				return nil, nil, ErrInvalid
			}
		}
	}
	if saved.Email == next.Email && saved.DisplayName == next.DisplayName && slices.Equal(saved.WorkFields, next.WorkFields) {
		return before, before, nil
	}
	next.Revision++
	_, err = tx.Exec(ctx, `INSERT INTO directory_profile_mappings(provider_id,revision,email_source,display_name_source,work_fields) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(provider_id) DO UPDATE SET revision=EXCLUDED.revision,email_source=EXCLUDED.email_source,display_name_source=EXCLUDED.display_name_source,work_fields=EXCLUDED.work_fields`, id, next.Revision, next.Email, next.DisplayName, next.WorkFields)
	return before, &next, err
}

func directoryFields(ctx context.Context, db queryer, provider, username string) directory.Fields {
	fields := directory.Fields{Source: username}
	err := db.QueryRow(ctx, `SELECT revision,email_source,display_name_source,work_fields,clock_timestamp() FROM directory_profile_mappings
 WHERE provider_id=$1 AND (email_source<>'none' OR display_name_source<>'none' OR cardinality(work_fields)>0)`, provider).Scan(&fields.Revision, &fields.EmailSource, &fields.NameSource, &fields.WorkFields, &fields.Started)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		slog.Warn("Directory profile mapping unavailable")
		return directory.Fields{Source: username}
	}
	return fields
}

func selectedFields(ctx context.Context, db queryer, provider string) *directory.Fields {
	fields := directoryFields(ctx, db, provider, "")
	if fields.Revision == 0 {
		return nil
	}
	return &fields
}

// The membership transaction already holds the Member lock used by local
// edits and SAML issuance. Recheck authority and mapping after provider I/O.
func applyDirectoryProfile(ctx context.Context, tx pgx.Tx, binding string, fields *directory.Fields) error {
	if fields == nil || fields.Revision == 0 {
		return nil
	}
	var org, member, name string
	err := tx.QueryRow(ctx, `SELECT m.organization_id::text,m.id::text,m.display_name FROM members m
 JOIN member_auth_factor_bindings b ON b.member_id=m.id AND b.id=m.authority_binding_id AND b.organization_id=m.organization_id
 JOIN directory_profile_mappings p ON p.provider_id=b.provider_id AND p.revision=$2
 WHERE b.id=$1 AND b.status='active' AND m.authority_kind='external'`, binding, fields.Revision).Scan(&org, &member, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if fields.NameSource != "" && fields.NameSource != "none" {
		if err := applyDirectoryName(ctx, tx, org, member, binding, name, fields); err != nil {
			return err
		}
	}
	if len(fields.WorkFields) > 0 {
		if err := applyDirectoryWork(ctx, tx, org, member, binding, fields); err != nil {
			return err
		}
	}
	if fields.EmailSource != "none" {
		return applyDirectoryEmail(ctx, tx, org, member, binding, fields)
	}
	return nil
}

func recordProfileCheck(ctx context.Context, tx pgx.Tx, binding, field, status string, fields *directory.Fields) (bool, error) {
	reason := fields.FailureReason
	if status == "unavailable" && slices.Contains(fields.DeniedFields, field) {
		reason = "permission_denied"
	}
	tag, err := tx.Exec(ctx, `INSERT INTO directory_profile_checks(binding_id,field,mapping_revision,started_at,status,failure_reason)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(binding_id,field) DO UPDATE SET
 mapping_revision=EXCLUDED.mapping_revision,started_at=EXCLUDED.started_at,status=EXCLUDED.status,failure_reason=EXCLUDED.failure_reason
 WHERE directory_profile_checks.mapping_revision<EXCLUDED.mapping_revision OR directory_profile_checks.started_at<EXCLUDED.started_at`, binding, field, fields.Revision, fields.Started, status, reason)
	return tag.RowsAffected() == 1, err
}

func applyDirectoryEmail(ctx context.Context, tx pgx.Tx, org, member, binding string, fields *directory.Fields) error {
	status, address := "unavailable", ""
	if fields.Email != nil {
		var err error
		address, err = normalizeMemberEmail(*fields.Email)
		status = "synced"
		if err != nil {
			status = "invalid"
		}
	}
	applied, err := recordProfileCheck(ctx, tx, binding, "email", status, fields)
	if err != nil || !applied || status != "synced" {
		return err
	}
	before, err := readMemberEmail(ctx, tx, org, member)
	if err != nil || before.Address == address {
		return err
	}
	result, err := writeMemberEmail(ctx, tx, org, member, address, "directory")
	if err != nil {
		return err
	}
	return recordManagementEvent(ctx, tx, managementEventActor{id: "directory"}, org, member, "member.email.update", result, map[string]any{"address": before.Address, "revision": before.Revision})
}

type FieldSync struct {
	ProviderID  string `json:"providerId"`
	SourceField string `json:"sourceField"`
	Status      string `json:"status"`
}

func readNameSync(ctx context.Context, db queryer, org, member string) (*FieldSync, error) {
	var result FieldSync
	err := db.QueryRow(ctx, `SELECT p.provider_id::text,p.display_name_source,coalesce(c.status,'pending')
 FROM members m JOIN member_auth_factor_bindings b ON b.id=m.authority_binding_id AND b.member_id=m.id AND b.status='active'
 JOIN directory_profile_mappings p ON p.provider_id=b.provider_id AND p.display_name_source<>'none'
 LEFT JOIN directory_profile_checks c ON c.binding_id=b.id AND c.field='displayName' AND c.mapping_revision=p.revision
 WHERE m.organization_id=$1 AND m.id=$2 AND m.authority_kind='external'`, org, member).Scan(&result.ProviderID, &result.SourceField, &result.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func applyDirectoryName(ctx context.Context, tx pgx.Tx, org, member, binding, before string, fields *directory.Fields) error {
	name := fields.DisplayName
	status := "synced"
	if name == "" {
		status = "unavailable"
	} else if !validText(name, 128) {
		status = "invalid"
	}
	applied, err := recordProfileCheck(ctx, tx, binding, "displayName", status, fields)
	if err != nil || !applied || status != "synced" || name == before {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE members SET display_name=$3,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2`, org, member, name); err != nil {
		return err
	}
	return recordManagementEvent(ctx, tx, managementEventActor{id: "directory"}, org, member, "member.update", MemberChange{DisplayName: &name}, map[string]any{"displayName": before})
}
