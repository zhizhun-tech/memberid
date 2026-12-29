package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Sharing writes take the same client row lock that fences code and refresh issuance.
func (service *ManagementService) changeOIDCSharing(ctx context.Context, principal Principal, organizationID, clientID, action string, enabled bool, change func(pgx.Tx, OIDCClientRegistration) (bool, error)) error {
	if !ValidID(organizationID, OrganizationKind) || !validOIDCClientID(clientID) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, organizationOIDCClientResource.require(action, organizationID, clientID)); err != nil {
			return err
		}
		app, err := scanOIDCClient(tx.QueryRow(ctx, "SELECT "+oidcClientColumns()+" FROM oidc_clients WHERE client_id=$1 FOR UPDATE", keyOf[OIDCApplication](clientID)))
		if err != nil {
			return err
		}
		changed, err := change(tx, app)
		if err != nil || !changed {
			return err
		}
		if err := recordEnrollmentChange(ctx, tx, keyOf[Organization](organizationID), keyOf[OIDCApplication](clientID), enabled); err != nil {
			return err
		}
		if enabled {
			// Invalidate outstanding reviews of a pending pair without granting access.
			if _, err := tx.Exec(ctx, `UPDATE management_application_identities SET directory_revision=directory_revision+1
 WHERE client_id=$1 AND organization_id=$2 AND directory_revision>0`, keyOf[OIDCApplication](clientID), keyOf[Organization](organizationID)); err != nil {
				return err
			}
		}
		return managementEvent(ctx, tx, principal, organizationID, "", "oidc.application."+action, map[string]any{
			"clientId": clientID, "displayName": app.DisplayName, "ownerOrganizationId": app.OwnerOrganizationID, "enabled": enabled,
		}, map[string]any{"enabled": !enabled})
	})
}

func withdrawExternalOrganizations(ctx context.Context, tx pgx.Tx, clientID, ownerID string) error {
	if _, err := tx.Exec(ctx, "DELETE FROM member_admissions WHERE client_id=$1 AND organization_id<>$2", keyOf[OIDCApplication](clientID), keyOf[Organization](ownerID)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM oidc_group_visibility WHERE client_id=$1 AND organization_id<>$2", keyOf[OIDCApplication](clientID), keyOf[Organization](ownerID)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE management_application_identities i SET revision=revision+1,token_floor=revision+1,
 directory_revision=directory_revision+1,member_lookup_grant=NULL,member_enumeration_grant=NULL,group_directory_read_grant=NULL
 WHERE client_id=$1 AND organization_id<>$2 AND (`+applicationIdentityHasGrant+" OR directory_revision>0)", keyOf[OIDCApplication](clientID), keyOf[Organization](ownerID)); err != nil {
		return err
	}
	if _, err := removeEnrollments(ctx, tx, clientID, "", ownerID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE oidc_grants SET revoked_at=now() WHERE client_id=$1 AND organization_id <> $2 AND revoked_at IS NULL", ParseKey[OIDCApplication](clientID), ParseKey[Organization](ownerID))
	return err
}

// Close organization consent in the same transaction as the enrollment.
// The decision trigger retains the interval and independent personal approvals.
func removeEnrollments(ctx context.Context, tx pgx.Tx, client, org, except string) (bool, error) {
	var changed bool
	err := tx.QueryRow(ctx, `WITH removed AS (
 DELETE FROM oidc_application_enablements WHERE client_id=$1
 AND ($2::uuid IS NULL OR organization_id=$2) AND ($3::uuid IS NULL OR organization_id<>$3)
 RETURNING organization_id
), directory_tokens AS (
 DELETE FROM management_application_tokens t USING management_application_identities i
 WHERE t.identity_id=i.id AND t.scim_scopes IS NOT NULL AND i.client_id=$1
 AND i.organization_id IN (SELECT organization_id FROM removed)
), email_closed AS (
 UPDATE oauth_personal_consents SET withdrawn_order=nextval('authentication_order')
 WHERE client_id=$1 AND permission=$4 AND withdrawn_order IS NULL
 AND organization_id IN (SELECT organization_id FROM removed)
), closed AS (
 UPDATE oauth_api_decisions SET preauthorized=false,offline_consent=false
 WHERE client_id=$1 AND authority='consumer' AND preauthorized
 AND organization_id IN (SELECT organization_id FROM removed)
) SELECT EXISTS(SELECT FROM removed)`, keyOf[OIDCApplication](client), OptionalKey[Organization](org), OptionalKey[Organization](except), ManagedEmailConsent).Scan(&changed)
	return changed, err
}

func (service *ManagementService) SetOIDCAudience(ctx context.Context, principal Principal, ownerID, clientID, audience string, revision int64) (OIDCApplication, error) {
	if revision < 1 {
		return OIDCApplication{}, ErrInvalid
	}
	return service.store.changeOIDCClient(ctx, principal, ownerID, clientID, revision, actionUpdate, false, func(app *OIDCClientRegistration) (bool, error) {
		return false, app.setAudience(audience)
	})
}

func (service *ManagementService) SetOIDCEnablement(ctx context.Context, principal Principal, organizationID, clientID string, enabled bool) error {
	return service.changeOIDCSharing(ctx, principal, organizationID, clientID, "enablement.update", enabled, func(tx pgx.Tx, app OIDCClientRegistration) (bool, error) {
		if organizationID == app.OwnerOrganizationID || !app.Published {
			return false, ErrNotFound
		}
		if enabled {
			if !app.Enabled {
				return false, ErrConflict
			}
			tag, err := tx.Exec(ctx, "INSERT INTO oidc_application_enablements(client_id,organization_id) VALUES($1,$2) ON CONFLICT DO NOTHING", keyOf[OIDCApplication](clientID), keyOf[Organization](organizationID))
			return tag.RowsAffected() == 1, storageError(err)
		}
		removed, err := removeEnrollments(ctx, tx, clientID, organizationID, "")
		if err != nil || !removed {
			return false, err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM member_admissions WHERE client_id=$1 AND organization_id=$2", keyOf[OIDCApplication](clientID), keyOf[Organization](organizationID)); err != nil {
			return false, err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM oidc_group_visibility WHERE client_id=$1 AND organization_id=$2", keyOf[OIDCApplication](clientID), keyOf[Organization](organizationID)); err != nil {
			return false, err
		}
		if _, err := tx.Exec(ctx, `UPDATE management_application_identities SET directory_revision=directory_revision+1,
 member_lookup_grant=NULL,member_enumeration_grant=NULL,group_directory_read_grant=NULL
 WHERE client_id=$1 AND organization_id=$2 AND directory_revision>0`, keyOf[OIDCApplication](clientID), keyOf[Organization](organizationID)); err != nil {
			return false, err
		}
		_, err = tx.Exec(ctx, "UPDATE oidc_grants SET revoked_at=now() WHERE client_id=$1 AND organization_id=$2 AND revoked_at IS NULL", ParseKey[OIDCApplication](clientID), ParseKey[Organization](organizationID))
		return true, err
	})
}
