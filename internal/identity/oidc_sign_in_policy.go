package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

const actionSignInPolicyUpdate = "signInPolicy.update"

func (service *ManagementService) OIDCSignInDefault(ctx context.Context, principal Principal, org string) (bool, error) {
	if !ValidID(org, OrganizationKind) {
		return false, ErrInvalid
	}
	if err := authorizeAll(ctx, service.store.pool, principal, organizationOIDCClientsResource.require(actionList, org)); err != nil {
		return false, err
	}
	var allowed bool
	err := service.store.pool.QueryRow(ctx, "SELECT oidc_external_allowed FROM organizations WHERE id=$1", keyOf[Organization](org)).Scan(&allowed)
	return allowed, storageError(err)
}

func (service *ManagementService) SetOIDCSignInDefault(ctx context.Context, principal Principal, org string, allowed bool) error {
	if !ValidID(org, OrganizationKind) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, organizationOIDCClientsResource.require(actionSignInPolicyUpdate, org)); err != nil {
			return err
		}
		var before bool
		if err := tx.QueryRow(ctx, "SELECT oidc_external_allowed FROM organizations WHERE id=$1", keyOf[Organization](org)).Scan(&before); err != nil {
			return storageError(err)
		}
		if before == allowed {
			return nil
		}
		// Issuance holds a shared client lock. Serialize both default transitions
		// with issuance, in the same order for all inherited enrollments.
		if _, err := tx.Exec(ctx, `SELECT c.client_id FROM oidc_clients c JOIN oidc_application_enablements e USING (client_id)
			WHERE e.organization_id=$1 AND e.allow_sign_in IS NULL ORDER BY c.client_id FOR UPDATE OF c`, ParseKey[Organization](org)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE organizations SET oidc_external_allowed=$2 WHERE id=$1", keyOf[Organization](org), allowed); err != nil {
			return err
		}
		if !allowed {
			if _, err := tx.Exec(ctx, `WITH blocked AS (
				UPDATE oidc_application_enablements SET activation_id=gen_random_uuid()
				WHERE organization_id=$1 AND allow_sign_in IS NULL RETURNING client_id
			) UPDATE oidc_grants g SET revoked_at=now() FROM blocked
			WHERE g.client_id=blocked.client_id AND g.organization_id=$1 AND g.revoked_at IS NULL`, ParseKey[Organization](org)); err != nil {
				return err
			}
		}
		return managementEvent(ctx, tx, principal, org, "", "oidc.applications.default.update",
			map[string]any{"allowEnrolledExternal": allowed}, map[string]any{"allowEnrolledExternal": before})
	})
}

type OIDCSignInPolicy struct {
	Policy        string `json:"policy"`
	SignInAllowed bool   `json:"signInAllowed"`
}

func (service *ManagementService) OIDCSignInPolicy(ctx context.Context, principal Principal, org, clientID string) (OIDCSignInPolicy, error) {
	var result OIDCSignInPolicy
	if !ValidID(org, OrganizationKind) || !validOIDCClientID(clientID) {
		return result, ErrInvalid
	}
	if err := authorizeAll(ctx, service.store.pool, principal, organizationOIDCClientsResource.require(actionList, org)); err != nil {
		return result, err
	}
	err := service.store.pool.QueryRow(ctx, `SELECT p.policy,p.allowed AND c.enabled FROM oidc_organization_application_policies p
		JOIN oidc_clients c USING (client_id) WHERE p.organization_id=$1 AND p.client_id=$2`, keyOf[Organization](org), keyOf[OIDCApplication](clientID)).Scan(&result.Policy, &result.SignInAllowed)
	return result, storageError(err)
}

func (service *ManagementService) SetOIDCSignInPolicy(ctx context.Context, principal Principal, org, clientID, policy string) error {
	if !ValidID(org, OrganizationKind) || !validOIDCClientID(clientID) || (policy != "inherit" && policy != "allow" && policy != "block") {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, organizationOIDCClientResource.require(actionSignInPolicyUpdate, org, clientID)); err != nil {
			return err
		}
		var owner, displayName string
		if err := tx.QueryRow(ctx, "SELECT owner_organization_id,display_name FROM oidc_clients WHERE client_id=$1 FOR UPDATE", keyOf[OIDCApplication](clientID)).Scan(ScanKey[Organization](&owner), &displayName); err != nil {
			return storageError(err)
		}
		var before string
		var wasAllowed bool
		if err := tx.QueryRow(ctx, "SELECT policy, allowed FROM oidc_organization_application_policies WHERE organization_id=$1 AND client_id=$2", keyOf[Organization](org), keyOf[OIDCApplication](clientID)).Scan(&before, &wasAllowed); err != nil {
			return storageError(err)
		}
		if before == policy {
			return nil
		}
		var allowed bool
		if owner == org {
			if policy == "allow" {
				return ErrInvalid
			}
			allowed = policy != "block"
			if _, err := tx.Exec(ctx, `UPDATE oidc_clients SET owner_blocked=NOT $2::boolean,
				owner_activation_id=CASE WHEN NOT $2::boolean THEN gen_random_uuid() ELSE owner_activation_id END WHERE client_id=$1`, keyOf[OIDCApplication](clientID), allowed); err != nil {
				return err
			}
		} else {
			var override *bool
			if policy != "inherit" {
				value := policy == "allow"
				override = &value
			}
			if err := tx.QueryRow(ctx, `UPDATE oidc_application_enablements e SET allow_sign_in=$3,
				activation_id=CASE WHEN $4 AND NOT coalesce($3,o.oidc_external_allowed) THEN gen_random_uuid() ELSE e.activation_id END
				FROM organizations o WHERE e.organization_id=o.id AND o.id=$1 AND e.client_id=$2
				RETURNING coalesce(e.allow_sign_in,o.oidc_external_allowed)`, keyOf[Organization](org), keyOf[OIDCApplication](clientID), override, wasAllowed).Scan(&allowed); err != nil {
				return err
			}
		}
		if wasAllowed && !allowed {
			if _, err := tx.Exec(ctx, "UPDATE oidc_grants SET revoked_at=now() WHERE client_id=$1 AND organization_id=$2 AND revoked_at IS NULL", ParseKey[OIDCApplication](clientID), ParseKey[Organization](org)); err != nil {
				return err
			}
		}
		return managementEvent(ctx, tx, principal, org, "", "oidc.application."+actionSignInPolicyUpdate,
			map[string]any{"clientId": clientID, "displayName": displayName, "policy": policy}, map[string]any{"policy": before})
	})
}
