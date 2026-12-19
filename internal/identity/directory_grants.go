package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Directory access depends on ownership or explicit enrollment. The sign-in
// policy and its activation ID may change without ending this relationship.
const directoryProfile = `o.id<>system_organization_id() AND NOT c.system
 AND c.registration @> '{"subjectKind":"member","clientCredentials":true}'
 AND NOT c.registration @> '{"managementAccess":true}'
 AND NOT c.registration @> '{"managementCli":true}'
 AND coalesce(c.registration->>'secret_sha256','') ~ '^[0-9a-fA-F]{64}$'`

const directoryUse = `(` + directoryProfile + `
 AND NOT EXISTS (SELECT FROM application_withdrawals w WHERE w.organization_id=o.id AND w.application_id=c.client_id)
 AND CASE WHEN c.owner_organization_id=o.id THEN NOT EXISTS (
   SELECT FROM oidc_application_enablements e WHERE e.organization_id=o.id AND e.client_id=c.client_id)
 ELSE c.published AND EXISTS (
   SELECT FROM oidc_application_enablements e WHERE e.organization_id=o.id AND e.client_id=c.client_id) END)`

type MemberAccess string

const (
	MemberAccessNone   MemberAccess = "none"
	MemberAccessLookup MemberAccess = "lookup"
	MemberAccessRead   MemberAccess = "read"
)

type directoryCapabilities struct {
	Members     MemberAccess
	Groups      bool
	Enrollments bool
}

// A replacement can both add and remove rights. Evaluate both directions
// independently so each change requires the matching administrator check.
func (next directoryCapabilities) addsTo(before directoryCapabilities) bool {
	return next.Members != before.Members && (next.Members == MemberAccessRead || before.Members == MemberAccessNone) ||
		next.Groups && !before.Groups || next.Enrollments && !before.Enrollments
}

func (a ApplicationIdentity) capabilities() directoryCapabilities {
	access := MemberAccessNone
	if a.MemberDirectoryRead {
		access = MemberAccessRead
	} else if a.memberLookup {
		access = MemberAccessLookup
	}
	return directoryCapabilities{access, a.GroupDirectoryRead, a.EnrollmentRead}
}

// The caller holds managementLock, authorizes the changed settings and writes
// the audit event in this transaction. Removing access remains possible while
// a client is disabled. A pending snapshot must be resolved separately.
func writeDirectoryCapabilities(ctx context.Context, tx pgx.Tx, current ApplicationIdentity, next directoryCapabilities) error {
	before := current.capabilities()
	if before == next {
		return nil
	}
	if next.Members != MemberAccessNone && next.Members != MemberAccessLookup && next.Members != MemberAccessRead {
		return ErrInvalid
	}
	org, client := keyOf[Organization](current.OrganizationID), keyOf[OIDCApplication](current.ClientID)
	if _, err := tx.Exec(ctx, `SELECT client_id FROM oidc_clients WHERE client_id=$1 FOR UPDATE`, client); err != nil {
		return err
	}
	if next.addsTo(before) {
		var allowed bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM oidc_clients c JOIN organizations o ON o.id=$1
 WHERE c.client_id=$2 AND `+availableApplication+` AND `+directoryUse+`
 AND (NOT $3 OR c.owner_organization_id=o.id)
 AND NOT EXISTS (SELECT FROM directory_grant_migrations m WHERE m.client_id=c.client_id AND m.organization_id=o.id AND m.pending_review))`,
			org, client, next.Enrollments).Scan(&allowed)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrIneligible
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO management_application_identities AS i
 (id,organization_id,client_id,assigned,revision,directory_revision,member_lookup_grant,member_enumeration_grant,group_directory_read_grant,enrollment_read_grant)
 VALUES($1,$2,$3,false,1,1,CASE WHEN $4 THEN gen_random_uuid() END,CASE WHEN $5 THEN gen_random_uuid() END,
 CASE WHEN $6 THEN gen_random_uuid() END,CASE WHEN $7 THEN gen_random_uuid() END)
 ON CONFLICT(organization_id,client_id) DO UPDATE SET
 directory_revision=i.directory_revision+1,
 member_lookup_grant=CASE WHEN $4 THEN coalesce(i.member_lookup_grant,excluded.member_lookup_grant) END,
 member_enumeration_grant=CASE WHEN $5 THEN coalesce(i.member_enumeration_grant,excluded.member_enumeration_grant) END,
 group_directory_read_grant=CASE WHEN $6 THEN coalesce(i.group_directory_read_grant,excluded.group_directory_read_grant) END,
 enrollment_read_grant=CASE WHEN $7 THEN coalesce(i.enrollment_read_grant,excluded.enrollment_read_grant) END`,
		keyOf[ApplicationIdentity](current.ID), org, client, next.Members != MemberAccessNone, next.Members == MemberAccessRead, next.Groups, next.Enrollments)
	return err
}
