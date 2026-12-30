package identity

import (
	"context"
	"errors"
	"log/slog"
	"math"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

// ProfileMapping has a separate revision so an edit cannot retire a sign-in.
type ProfileMapping struct {
	Revision int64  `json:"revision"`
	Email    string `json:"email"`
}

// The provider edit holds the organization and application locks.
func configureMapping(ctx context.Context, tx pgx.Tx, id string, input *ProfileMapping) (before, after *ProfileMapping, err error) {
	var saved ProfileMapping
	err = tx.QueryRow(ctx, "SELECT revision,email_source FROM directory_profile_mappings WHERE provider_id=$1", id).Scan(&saved.Revision, &saved.Email)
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
	if saved.Email == input.Email {
		return before, before, nil
	}
	next := *input
	next.Revision++
	_, err = tx.Exec(ctx, `INSERT INTO directory_profile_mappings(provider_id,revision,email_source) VALUES($1,$2,$3)
 ON CONFLICT(provider_id) DO UPDATE SET revision=EXCLUDED.revision,email_source=EXCLUDED.email_source`, id, next.Revision, next.Email)
	return before, &next, err
}

func directoryFields(ctx context.Context, db queryer, provider, username string) directory.Fields {
	fields := directory.Fields{Source: username}
	err := db.QueryRow(ctx, `SELECT revision,email_source,clock_timestamp() FROM directory_profile_mappings
 WHERE provider_id=$1 AND email_source<>'none'`, provider).Scan(&fields.Revision, &fields.EmailSource, &fields.Started)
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
	var org, member string
	err := tx.QueryRow(ctx, `SELECT m.organization_id::text,m.id::text FROM members m
 JOIN member_auth_factor_bindings b ON b.member_id=m.id AND b.id=m.authority_binding_id AND b.organization_id=m.organization_id
 JOIN directory_profile_mappings p ON p.provider_id=b.provider_id AND p.revision=$2
 WHERE b.id=$1 AND b.status='active' AND m.authority_kind='external'`, binding, fields.Revision).Scan(&org, &member)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return applyDirectoryEmail(ctx, tx, org, member, binding, fields)
}

func recordProfileCheck(ctx context.Context, tx pgx.Tx, binding, field, status string, fields *directory.Fields) (bool, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO directory_profile_checks(binding_id,field,mapping_revision,started_at,status)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(binding_id,field) DO UPDATE SET
 mapping_revision=EXCLUDED.mapping_revision,started_at=EXCLUDED.started_at,status=EXCLUDED.status
 WHERE directory_profile_checks.mapping_revision<EXCLUDED.mapping_revision OR directory_profile_checks.started_at<EXCLUDED.started_at`, binding, field, fields.Revision, fields.Started, status)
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
