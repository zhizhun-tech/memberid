package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

type DirectoryGrantChange struct {
	ExpectedRevision               *int64       `json:"expectedRevision"`
	MemberAccess                   MemberAccess `json:"memberAccess"`
	GroupDirectoryRead             *bool        `json:"groupDirectoryRead"`
	EnrollmentRead                 *bool        `json:"enrollmentRead"`
	ExpectedGroupSelectionRevision *int64       `json:"expectedGroupSelectionRevision"`
	ExpectedActivationID           *string      `json:"expectedActivationId"`
}

type DirectoryMigrationDecision struct {
	ExpectedRevision *int64        `json:"expectedRevision"`
	Decision         string        `json:"decision"`
	MemberAccess     *MemberAccess `json:"memberAccess"`
	SignInPolicy     *string       `json:"signInPolicy"`
}

func (s *ManagementService) ReplaceDirectoryGrant(ctx context.Context, p Principal, org, client string, change DirectoryGrantChange) (DirectoryGrant, error) {
	if change.GroupDirectoryRead == nil || !slices.Contains([]MemberAccess{MemberAccessNone, MemberAccessLookup, MemberAccessRead}, change.MemberAccess) ||
		change.ExpectedActivationID != nil && !ParseRuntimeUUID(*change.ExpectedActivationID).Valid ||
		change.ExpectedGroupSelectionRevision != nil && *change.ExpectedGroupSelectionRevision < 1 {
		return DirectoryGrant{}, ErrInvalid
	}
	return s.changeDirectoryGrant(ctx, p, org, client, change.ExpectedRevision, "replace", func(tx pgx.Tx, d directoryRecord) error {
		if d.Pending != nil {
			return ErrConflict
		}
		if (change.EnrollmentRead != nil) != (d.Relationship == "owner") {
			return ErrInvalid
		}
		// An all-off consumer has no durable grant revision until the first
		// write. Fence a withdrawal and re-enrollment since that first review.
		// This guard is never used to decide ongoing directory access.
		if change.ExpectedActivationID == nil && d.Revision == 0 && d.Relationship == "consumer" {
			return ErrInvalid
		}
		if change.ExpectedActivationID != nil && *change.ExpectedActivationID != d.ActivationID {
			return ErrConflict
		}
		if *change.GroupDirectoryRead && !d.Configured.GroupDirectoryRead && change.ExpectedGroupSelectionRevision == nil {
			return ErrInvalid
		}
		if change.ExpectedGroupSelectionRevision != nil && *change.ExpectedGroupSelectionRevision != d.GroupSelectionRevision {
			return ErrConflict
		}
		next := directoryCapabilities{Members: change.MemberAccess, Groups: *change.GroupDirectoryRead, Enrollments: change.EnrollmentRead != nil && *change.EnrollmentRead}
		current := d.identity.capabilities()
		if current == next {
			return nil
		}
		if next.addsTo(current) {
			if err := authorizeAll(ctx, tx, p, roleAssignmentsResource.require(actionCreate, org)); err != nil {
				return err
			}
		}
		if current.addsTo(next) {
			if err := authorizeAll(ctx, tx, p, applicationRoleAssignmentResource.require(actionDelete, org, d.identity.ID)); err != nil {
				return err
			}
		}
		if d.identity.ID == "" {
			id, err := newResourceKey[ApplicationIdentity]()
			if err != nil {
				return err
			}
			d.identity.ID = id.String()
		}
		return writeDirectoryCapabilities(ctx, tx, d.identity, next)
	})
}

func (s *ManagementService) ResolveDirectoryGrantMigration(ctx context.Context, p Principal, org, client string, decision DirectoryMigrationDecision) (DirectoryGrant, error) {
	switch decision.Decision {
	case "revoke":
		if decision.MemberAccess != nil || decision.SignInPolicy != nil {
			return DirectoryGrant{}, ErrInvalid
		}
	case "enroll", "grant":
		if decision.MemberAccess == nil || (*decision.MemberAccess != MemberAccessLookup && *decision.MemberAccess != MemberAccessRead) {
			return DirectoryGrant{}, ErrInvalid
		}
		if decision.Decision == "enroll" {
			if decision.SignInPolicy == nil || *decision.SignInPolicy != "block" {
				return DirectoryGrant{}, ErrInvalid
			}
		} else if decision.SignInPolicy != nil {
			return DirectoryGrant{}, ErrInvalid
		}
	default:
		return DirectoryGrant{}, ErrInvalid
	}
	return s.changeDirectoryGrant(ctx, p, org, client, decision.ExpectedRevision, decision.Decision, func(tx pgx.Tx, d directoryRecord) error {
		if d.Pending == nil || d.identity.ID == "" {
			return ErrConflict
		}
		if !slices.Contains(d.Pending.Decisions, decision.Decision) {
			return ErrIneligible
		}
		oid, cid := keyOf[Organization](org), keyOf[OIDCApplication](client)
		if decision.Decision == "revoke" {
			if err := authorizeAll(ctx, tx, p, applicationRoleAssignmentResource.require(actionDelete, org, d.identity.ID)); err != nil {
				return err
			}
		} else if err := authorizeAll(ctx, tx, p, roleAssignmentsResource.require(actionCreate, org)); err != nil {
			return err
		}
		if decision.Decision == "enroll" {
			if err := authorizeAll(ctx, tx, p, organizationOIDCClientResource.require("enablement.update", org, client),
				organizationOIDCClientResource.require(actionSignInPolicyUpdate, org, client)); err != nil {
				return err
			}
			if d.SelectedGroupCount != 0 {
				return ErrConflict
			}
			// Insert the block itself. At no point can this enrollment inherit an allow.
			if _, err := tx.Exec(ctx, `INSERT INTO oidc_application_enablements(organization_id,client_id,allow_sign_in)
    VALUES($1,$2,false)`, oid, cid); err != nil {
				return storageError(err)
			}
			if err := recordEnrollmentChange(ctx, tx, oid, cid, true); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE directory_grant_migrations SET pending_review=false
   WHERE organization_id=$1 AND client_id=$2 AND pending_review`, oid, cid)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if decision.Decision == "revoke" {
			// The snapshot never conferred authority. Advance the review
			// revision without clearing any independently retained grant.
			_, err = tx.Exec(ctx, `UPDATE management_application_identities SET directory_revision=directory_revision+1
    WHERE organization_id=$1 AND client_id=$2`, oid, cid)
			return err
		}
		next := d.identity.capabilities()
		next.Members = *decision.MemberAccess
		return writeDirectoryCapabilities(ctx, tx, d.identity, next)
	})
}

func (s *ManagementService) changeDirectoryGrant(ctx context.Context, p Principal, org, client string, revision *int64, action string, apply func(pgx.Tx, directoryRecord) error) (DirectoryGrant, error) {
	var result DirectoryGrant
	if revision == nil || *revision < 0 || !validOIDCClientID(client) {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := s.authorizeDirectoryReview(ctx, tx, p, org); err != nil {
			return err
		}
		// Take the issuance lock before reading any state used by this decision.
		if _, err := tx.Exec(ctx, "SELECT client_id FROM oidc_clients WHERE client_id=$1 FOR UPDATE", keyOf[OIDCApplication](client)); err != nil {
			return err
		}
		d, err := directoryRecordFor(ctx, tx, org, client)
		if err != nil {
			return err
		}
		if d.Revision != *revision {
			return ErrConflict
		}
		if err := apply(tx, d); err != nil {
			return err
		}
		// Return the reviewed pair even if revoking its last pending right has
		// removed it from the caller's inventory.
		after, err := scanDirectoryRecord(tx.QueryRow(ctx, directoryReviewQuery, keyOf[Organization](org), keyOf[OIDCApplication](client)))
		if err != nil {
			return err
		}
		result = after.DirectoryGrant
		if d.Revision == result.Revision {
			if d.Pending != nil {
				return ErrConflict
			}
			return nil
		}
		previous := map[string]any{"configured": d.Configured, "relationship": d.Relationship, "signInPolicy": d.SignInPolicy, "revision": d.Revision}
		reason := "administratorReview"
		if d.Pending != nil {
			previous["pending"] = d.Pending
			reason = "migrationReview"
		}
		return managementEvent(ctx, tx, p, org, "", "oidc.application.directoryGrant."+action, map[string]any{
			"clientId": client, "displayName": d.DisplayName, "ownerOrganizationId": d.OwnerOrganizationID,
			"configured": result.Configured, "revision": result.Revision, "relationship": result.Relationship, "signInPolicy": result.SignInPolicy,
			"reason": reason, "groupSelectionRevision": result.GroupSelectionRevision, "selectedGroupCount": result.SelectedGroupCount,
		}, previous)
	})
	if err != nil {
		return DirectoryGrant{}, err
	}
	return result, nil
}
