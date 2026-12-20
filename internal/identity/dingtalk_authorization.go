package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

// SynchronizeAuthorization checks the stored credentials, never an unaccepted candidate.
// Only a successful fresh token or an explicit authorization denial changes the observation.
func (applications *DingTalkApplications) SynchronizeAuthorization(ctx context.Context, organizationID string) (DingTalkApplication, error) {
	return applications.SynchronizeSource(ctx, organizationID, "")
}

func (applications *DingTalkApplications) SynchronizeSource(ctx context.Context, organizationID, providerID string) (DingTalkApplication, error) {
	organization, err := applications.store.Organization(ctx, ParseKey[Organization](organizationID))
	if err != nil {
		return DingTalkApplication{}, err
	}
	if organization.Status != "enabled" {
		return DingTalkApplication{}, ErrIneligible
	}
	app, err := applications.loadSource(ctx, organizationID, providerID)
	if err != nil {
		return DingTalkApplication{}, err
	}
	err = applications.checker.CheckAuthorization(ctx, app.CorpID, app.ClientID, app.Secret)
	status := "active"
	if errors.Is(err, dingtalk.ErrAuthorizationDenied) {
		status = "revoked"
	} else if err != nil {
		return DingTalkApplication{}, unavailableProvider(err)
	}
	return applications.recordAuthorization(ctx, app.DingTalkApplication, organization.lifecycleRevision, status)
}

// Configuration, organization lifecycle, and observation revisions prevent delayed results from
// overwriting a newer decision. A conflict requires a new provider check, not a blind write retry.
func (applications *DingTalkApplications) recordAuthorization(ctx context.Context, observed DingTalkApplication, lifecycle int64, status string) (DingTalkApplication, error) {
	var result DingTalkApplication
	err := pgx.BeginFunc(ctx, applications.store.pool, func(tx pgx.Tx) error {
		organization, err := readOrganization(tx.QueryRow(ctx, "SELECT "+organizationColumns()+" FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](observed.OrganizationID)))
		if err != nil {
			return err
		}
		if organization.Status != "enabled" || organization.lifecycleRevision != lifecycle {
			return ErrConflict
		}
		current, _, err := readApplication(tx.QueryRow(ctx, "SELECT "+applicationColumns+" FROM dingtalk_applications WHERE organization_id=$1 AND provider_id=$2 FOR UPDATE", keyOf[Organization](observed.OrganizationID), observed.ProviderID))
		if err != nil {
			return err
		}
		if current.Revision != observed.Revision || current.AuthorizationRevision != observed.AuthorizationRevision || current.ProviderID != observed.ProviderID {
			return ErrConflict
		}
		// Every observation supersedes older authorization checks. Only a status
		// change invalidates directory selections, even if access is later restored.
		result, _, err = readApplication(tx.QueryRow(ctx, `UPDATE dingtalk_applications
 SET authorization_status=$3,authorization_revision=authorization_revision+1,
 last_revocation_revision=CASE WHEN $3='revoked' AND authorization_status='active' THEN directory_revision+1 ELSE last_revocation_revision END,
 directory_revision=directory_revision+CASE WHEN authorization_status<>$3 THEN 1 ELSE 0 END,
 authorization_verified_at=clock_timestamp(),
 updated_at=CASE WHEN authorization_status<>$3 THEN clock_timestamp() ELSE updated_at END
 WHERE organization_id=$1 AND provider_id=$2 RETURNING `+applicationColumns, keyOf[Organization](observed.OrganizationID), observed.ProviderID, status))
		return err
	})
	return result, err
}
