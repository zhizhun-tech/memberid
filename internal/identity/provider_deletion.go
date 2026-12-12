package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type ProviderDeletionImpact struct {
	OrganizationID         string `json:"organizationId"`
	OrganizationName       string `json:"organizationName"`
	ProviderID             string `json:"providerId"`
	DisplayName            string `json:"displayName"`
	Revision               int64  `json:"revision"`
	AffectedMembers        int    `json:"affectedMembers"`
	LosingLastSignIn       int    `json:"losingLastSignIn"`
	LosesLastAdministrator bool   `json:"losesLastAdministrator"`
}

func providerDeletionTable(org, kind, id string) (string, error) {
	if !ValidID(org, OrganizationKind) || !validProviderID(id) {
		return "", ErrInvalid
	}
	switch kind {
	case "feishu":
		return "feishu_applications", nil
	case "dingtalk":
		return "dingtalk_applications", nil
	default:
		return "", ErrInvalid
	}
}

// Bound members can already be blocked or the source can already be disabled.
// Count only a currently usable, last method as a loss of sign-in.
func providerDeletionImpact(ctx context.Context, db queryer, table, org, kind, id string) (ProviderDeletionImpact, error) {
	impact := ProviderDeletionImpact{OrganizationID: org, ProviderID: id}
	err := db.QueryRow(ctx, `WITH affected AS (
		SELECT DISTINCT b.member_id FROM member_auth_factor_bindings b JOIN authentication_factors f ON f.id=b.authentication_factor_id
		WHERE b.organization_id=resource_uuid($1,'org') AND f.type=$2 AND f.provider_id=$3 AND b.status='active'
	), usable AS (
		SELECT b.member_id, bool_and(f.type=$2 AND f.provider_id=$3) AS only_source`+eligibleBindings+`
		AND b.organization_id=resource_uuid($1,'org') AND b.member_id IN (SELECT member_id FROM affected) GROUP BY b.member_id
	) SELECT o.name,a.display_name,a.revision,(SELECT count(*) FROM affected),(SELECT count(*) FROM usable WHERE only_source),
	  (SELECT coalesce(bool_and(f.type=$2 AND f.provider_id=$3),false)`+availableAdministratorBindings+`)
	  FROM `+table+` a JOIN organizations o ON o.id=a.organization_id WHERE o.id=resource_uuid($1,'org') AND a.provider_id=$3`, org, kind, id).
		Scan(&impact.OrganizationName, &impact.DisplayName, &impact.Revision, &impact.AffectedMembers, &impact.LosingLastSignIn, &impact.LosesLastAdministrator)
	return impact, storageError(err)
}

func (service *ManagementService) PreviewProviderDeletion(ctx context.Context, principal Principal, org, kind, id string) (ProviderDeletionImpact, error) {
	table, err := providerDeletionTable(org, kind, id)
	if err != nil {
		return ProviderDeletionImpact{}, err
	}
	if err := service.store.authorizeManagementRead(ctx, principal, providerResource.require(actionDelete, org, kind, id)); err != nil {
		return ProviderDeletionImpact{}, err
	}
	return providerDeletionImpact(ctx, service.store.pool, table, org, kind, id)
}

func (service *ManagementService) DeleteProvider(ctx context.Context, principal Principal, org, kind, id string, expectedRevision int64, affected, losing int) error {
	if !principal.management() {
		return ErrForbidden
	}
	table, err := providerDeletionTable(org, kind, id)
	if err != nil {
		return err
	}
	if expectedRevision < 1 || affected < 0 || losing < 0 || losing > affected {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, providerResource.require(actionDelete, org, kind, id)); err != nil {
			return err
		}
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](org)).Scan(&status); err != nil {
			return storageError(err)
		}
		impact, err := providerDeletionImpact(ctx, tx, table, org, kind, id)
		if errors.Is(err, ErrNotFound) {
			// Only repeat a confirmed deletion of this exact source in this organization.
			var deleted bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM management_events WHERE organization_id=$1 AND action='provider.delete'
				AND changes->>'type'=$2 AND changes->>'providerId'=$3)`, org, kind, id).Scan(&deleted); err != nil {
				return err
			}
			if deleted {
				return nil
			}
		}
		if err != nil {
			return err
		}
		if status != "enabled" {
			return ErrIneligible
		}
		if expectedRevision != impact.Revision || affected != impact.AffectedMembers || losing != impact.LosingLastSignIn {
			return ErrConflict
		}
		before, err := availableAdministrators(ctx, tx, org)
		if err != nil {
			return err
		}
		// Code exchange takes a shared organization lock. Revoke sessions before
		// their grants so an in-flight refresh cannot leave a usable successor.
		if _, err := tx.Exec(ctx, `UPDATE authentication_sessions s SET revoked_at=now() FROM authentication_factors f
			WHERE s.revoked_at IS NULL AND s.verification->'factor'->>'id'=resource_id(f.id,'af') AND f.type=$1 AND f.provider_id=$2`, kind, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE oidc_grants g SET revoked_at=now() FROM authentication_factors f
			WHERE g.revoked_at IS NULL AND g.data->>'factorId'=resource_id(f.id,'af') AND f.type=$1 AND f.provider_id=$2`, kind, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE member_auth_factor_bindings b SET status='revoked',revoked_at=coalesce(b.revoked_at,now()),source_deleted=true
			FROM authentication_factors f WHERE b.organization_id=$1 AND f.id=b.authentication_factor_id AND f.type=$2 AND f.provider_id=$3`, keyOf[Organization](org), kind, id); err != nil {
			return err
		}
		if kind == "dingtalk" {
			for _, query := range []string{
				"DELETE FROM system_dingtalk_admissions WHERE provider_id=$1",
				"DELETE FROM dingtalk_events WHERE provider_id=$1",
				"DELETE FROM dingtalk_identities WHERE provider_id=$1",
			} {
				if _, err := tx.Exec(ctx, query, id); err != nil {
					return err
				}
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE organization_id=$1 AND provider_id=$2", keyOf[Organization](org), id); err != nil {
			return err
		}
		if err := preserveAdministrators(ctx, tx, org, before); err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, org, "", "provider.delete", map[string]any{"type": kind, "providerId": id, "displayName": impact.DisplayName, "affectedMembers": affected, "losingLastSignIn": losing}, nil)
	})
}
