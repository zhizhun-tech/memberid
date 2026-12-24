package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Earlier approvals of "email" explicitly covered no disclosure. Keep the
// new consent description distinct in history without changing the wire scope.
const ManagedEmailConsent = "email (managed address and verification status)"

type EmailSharing struct {
	Policy string `json:"policy"`
}

const emailSharingQuery = `SELECT e.email_sharing,c.display_name
 FROM oidc_application_enablements e
 JOIN oidc_organization_application_policies p USING (organization_id,client_id)
 JOIN oidc_clients c USING (client_id)
 WHERE e.organization_id=$1 AND e.client_id=$2 AND c.registration->'redirect_uris'->>0 IS NOT NULL`

func (service *ManagementService) OIDCEmailSharing(ctx context.Context, principal Principal, org, client string, change *EmailSharing) (EmailSharing, error) {
	var result EmailSharing
	if !ValidID(org, OrganizationKind) || !validOIDCClientID(client) {
		return result, ErrInvalid
	}
	organization, app := keyOf[Organization](org), keyOf[OIDCApplication](client)
	var name string
	if change == nil {
		if err := service.store.authorizeManagementRead(ctx, principal, organizationOIDCClientsResource.require(actionList, org)); err != nil {
			return result, err
		}
		err := service.store.pool.QueryRow(ctx, emailSharingQuery, organization, app).Scan(&result.Policy, &name)
		return result, storageError(err)
	}
	switch change.Policy {
	case "disabled", "member", "organization":
	default:
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, organizationOIDCClientResource.require(actionSignInPolicyUpdate, org, client)); err != nil {
			return err
		}
		var before string
		if err := tx.QueryRow(ctx, emailSharingQuery+" FOR UPDATE OF c", organization, app).Scan(&before, &name); err != nil {
			return storageError(err)
		}
		if before == change.Policy {
			return nil
		}
		// Fence pending interactions at an expansion from no disclosure.
		// A downgrade closes only the organization's approval interval.
		_, err := tx.Exec(ctx, `WITH decision AS (SELECT nextval('authentication_order') AS n)
 UPDATE oidc_application_enablements SET email_sharing=$3,
 email_since=CASE WHEN email_sharing='disabled' THEN n ELSE email_since END,
 email_approvals=CASE WHEN $3='organization' THEN email_approvals + int8multirange(int8range(n,NULL))
                      ELSE email_approvals - int8multirange(int8range(n,NULL)) END
 FROM decision WHERE organization_id=$1 AND client_id=$2`, organization, app, change.Policy)
		if err != nil {
			return err
		}
		if change.Policy == "disabled" {
			if err := withdrawEmailConsents(ctx, tx, organization, app); err != nil {
				return err
			}
		}
		return managementEvent(ctx, tx, principal, org, "", "oidc.application.emailSharing.update",
			map[string]any{"clientId": client, "displayName": name, "policy": change.Policy}, map[string]any{"policy": before})
	})
	return *change, err
}

func withdrawEmailConsents(ctx context.Context, tx pgx.Tx, organization resourceKey[Organization], app resourceKey[OIDCApplication]) error {
	_, err := tx.Exec(ctx, `UPDATE oauth_personal_consents SET withdrawn_order=nextval('authentication_order')
 WHERE organization_id=$1 AND client_id=$2 AND permission=$3 AND withdrawn_order IS NULL`, organization, app, ManagedEmailConsent)
	return err
}

// UserInfoEmail reads the address and continuous disclosure authority in
// one snapshot. Neither a later approval nor a new use can fill a gap.
func (s *Store) UserInfoEmail(ctx context.Context, org, client, member, recipient string, since int64, offline bool) (string, error) {
	var address string
	err := s.pool.QueryRow(ctx, `SELECT coalesce((
 SELECT m.address FROM oidc_application_enablements e JOIN member_emails m USING (organization_id)
 WHERE e.organization_id=$1 AND e.client_id=$2 AND m.member_id=$3
 AND e.email_sharing<>'disabled' AND e.email_since<=$4
 AND (CASE WHEN $5 THEN '{}'::int8multirange ELSE e.email_approvals END +
      coalesce((SELECT range_agg(int8range(approved_order,withdrawn_order)) FROM oauth_personal_consents
       WHERE organization_id=$1 AND client_id=$2 AND member_id=$3 AND permission=$6
       AND recipient=$7 AND (NOT $5 OR offline)), '{}'::int8multirange)) @> int8range($4,NULL)
 ),'')`, keyOf[Organization](org), keyOf[OIDCApplication](client), keyOf[Member](member), since, offline, ManagedEmailConsent, recipient).Scan(&address)
	return address, err
}
