package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// A Trust Binding is the relationship between one local Application Identity
// and one Service Account. Its approval revision is independent of either key.
type TrustBinding struct{}

type ServiceAccessReview struct {
	Permissions           []ServicePermission `json:"permissions"`
	OrganizationID        string              `json:"organizationId"`
	ClientID              string              `json:"clientId"`
	ClientName            string              `json:"clientName"`
	ControllerID          string              `json:"controllerId"`
	ControllerName        string              `json:"controllerName"`
	ApplicationIdentityID string              `json:"applicationIdentityId,omitempty"`
	ServiceAccountID      string              `json:"serviceAccountId,omitempty"`
	ServiceAccountName    string              `json:"serviceAccountName,omitempty"`
	BindingID             string              `json:"bindingId,omitempty"`
	Revision              int64               `json:"revision"`
	Enabled               bool                `json:"enabled"`
	Available             bool                `json:"available"`
	Review                string              `json:"review"`
}

type ServiceAccessChange struct {
	ExpectedReview string `json:"expectedReview"`
	Enabled        *bool  `json:"enabled"`
}

// An empty account here is the separate, direct Application access route.
// Only show an unpublished external registration to review a prior decision.
func readServiceAccess(ctx context.Context, db queryer, org, client, account string) (ServiceAccessReview, error) {
	r := ServiceAccessReview{OrganizationID: org, ClientID: client, ServiceAccountID: account}
	var orgRevision, ownerRevision, clientRevision, accountRevision int64
	var generations string
	err := db.QueryRow(ctx, `SELECT c.display_name,owner.id,owner.display_name,i.id,
 coalesce(a.display_name,''),b.id,
 CASE WHEN a.id IS NULL THEN coalesce(i.service_revision,0) ELSE coalesce(b.revision,0) END,
 CASE WHEN a.id IS NULL THEN coalesce(i.service_enabled,false) ELSE coalesce(b.trusted,false) END,
 coalesce((`+availableApplication+`) AND owner.status='enabled' AND (c.published OR owner.id=o.id)
   AND (a.id IS NULL OR a.status='active'),false),
 o.lifecycle_revision,owner.lifecycle_revision,c.revision,coalesce(a.revision,0),
 (SELECT coalesce(jsonb_agg(jsonb_build_array(k.id,k.retire_at,k.compromised) ORDER BY k.id)::text,'') FROM service_keys k WHERE k.client_id=c.client_id)
 FROM organizations o JOIN oidc_clients c ON c.client_id=$2
 JOIN organizations owner ON owner.id=c.owner_organization_id
 LEFT JOIN management_application_identities i ON i.organization_id=o.id AND i.client_id=c.client_id
 LEFT JOIN service_accounts a ON a.organization_id=o.id AND a.id=$3
 LEFT JOIN service_trust_bindings b ON b.identity_id=i.id AND b.account_id=a.id
 WHERE o.id=$1 AND NOT c.system AND ($3::uuid IS NULL OR a.id IS NOT NULL)
 AND (owner.id=o.id OR c.published OR b.id IS NOT NULL OR ($3 IS NULL AND i.service_revision>0))`,
		ParseKey[Organization](org), ParseKey[OIDCApplication](client), OptionalKey[ServiceAccount](account)).Scan(
		&r.ClientName, ScanKey[Organization](&r.ControllerID), &r.ControllerName, ScanOptionalKey[ApplicationIdentity](&r.ApplicationIdentityID),
		&r.ServiceAccountName, ScanOptionalKey[TrustBinding](&r.BindingID), &r.Revision, &r.Enabled, &r.Available,
		&orgRevision, &ownerRevision, &clientRevision, &accountRevision, &generations)
	if err != nil {
		return ServiceAccessReview{}, storageError(err)
	}
	subject := account
	if subject == "" {
		subject = r.ApplicationIdentityID
	}
	permissions, decisions, err := serviceAccessImpact(ctx, db, org, client, subject)
	if err != nil {
		return r, err
	}
	r.Permissions = permissions
	r.Review = reviewKey("service access", r, orgRevision, ownerRevision, clientRevision, accountRevision, generations, decisions)
	return r, nil
}

func (s *ManagementService) ServiceAccess(ctx context.Context, p Principal, org, client, account string) (ServiceAccessReview, error) {
	if p.kind != memberPrincipal {
		return ServiceAccessReview{}, ErrForbidden
	}
	var result ServiceAccessReview
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, p, serviceAccessResource.require(actionGet, org, client)); err != nil {
			return err
		}
		var err error
		result, err = readServiceAccess(ctx, tx, org, client, account)
		return err
	})
	return result, err
}

func (s *ManagementService) SetServiceAccess(ctx context.Context, p Principal, org, client, account string, in ServiceAccessChange) (ServiceAccessReview, error) {
	var result ServiceAccessReview
	if p.kind != memberPrincipal || p.clientID.String() == client {
		return result, ErrForbidden
	}
	if in.ExpectedReview == "" || in.Enabled == nil {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, serviceAccessResource.require(actionUpdate, org, client)); err != nil {
			return err
		}
		before, err := readServiceAccess(ctx, tx, org, client, account)
		if err != nil {
			return err
		}
		enable := *in.Enabled
		if before.Review != in.ExpectedReview || before.Enabled == enable || enable && !before.Available {
			return ErrConflict
		}
		owner := ParseKey[Organization](org)
		app := ParseKey[OIDCApplication](client)
		identity := ParseKey[ApplicationIdentity](before.ApplicationIdentityID)
		if before.ApplicationIdentityID == "" {
			identity, err = newResourceKey[ApplicationIdentity]()
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision)
 VALUES($1,$2,$3,false,1)`, identity, owner, app); err != nil {
				return storageError(err)
			}
		}
		action := "applicationIdentity.serviceAccess"
		if account == "" {
			_, err = tx.Exec(ctx, `UPDATE management_application_identities SET service_enabled=$2,service_revision=service_revision+1 WHERE id=$1`, identity, enable)
		} else {
			action = "serviceAccount.trust"
			if before.BindingID == "" {
				binding, e := newResourceKey[TrustBinding]()
				if e != nil {
					return e
				}
				_, err = tx.Exec(ctx, `INSERT INTO service_trust_bindings(id,organization_id,identity_id,account_id,trusted) VALUES($1,$2,$3,$4,true)`, binding, owner, identity, ParseKey[ServiceAccount](account))
			} else {
				_, err = tx.Exec(ctx, `UPDATE service_trust_bindings SET trusted=$2,revision=revision+1 WHERE id=$1`, ParseKey[TrustBinding](before.BindingID), enable)
			}
		}
		if err != nil {
			return storageError(err)
		}
		result, err = readServiceAccess(ctx, tx, org, client, account)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", action, result, map[string]any{"enabled": before.Enabled, "revision": before.Revision})
	})
	return result, err
}

// A client that stops offering a service must not regain withdrawn paths
// when republished. A credential rotation does not call this function.
func withdrawServiceAccess(ctx context.Context, tx pgx.Tx, client, exceptOrg string) error {
	if _, err := tx.Exec(ctx, `UPDATE service_grants SET approved=false,revision=gen_random_uuid()
 WHERE recipient_id=$1 AND approved AND ($2::uuid IS NULL OR (authority='consumer' AND organization_id<>$2))`,
		ParseKey[OIDCApplication](client), OptionalKey[Organization](exceptOrg)); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `WITH affected AS (
 SELECT id FROM management_application_identities WHERE client_id=$1 AND ($2::uuid IS NULL OR organization_id<>$2)
 ), closed AS (
 UPDATE management_application_identities SET service_enabled=false,service_revision=service_revision+1
 WHERE service_enabled AND id IN (SELECT id FROM affected)
 )
 UPDATE service_trust_bindings SET trusted=false,revision=revision+1 WHERE trusted AND identity_id IN (SELECT id FROM affected)`,
		ParseKey[OIDCApplication](client), OptionalKey[Organization](exceptOrg))
	return err
}
