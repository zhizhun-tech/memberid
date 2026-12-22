package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type PublisherDomain struct {
	DomainID string `json:"domainId"`
	Name     string `json:"name"`
}

type PublisherDomainChange struct {
	Operation        string `json:"operation"`
	ExpectedDomainID string `json:"expectedDomainId"`
	DomainID         string `json:"domainId,omitempty"`
}

// PublisherDomain is independent of publication, login policy and consent.
// The protocol and owner must match the registration even for a platform administrator.
func (s *ManagementService) PublisherDomain(ctx context.Context, p Principal, saml bool, org, app string, change *PublisherDomainChange) (PublisherDomain, error) {
	var result PublisherDomain
	if !ValidID(org, OrganizationKind) || !ValidID(app, ApplicationKind) {
		return result, ErrInvalid
	}
	collection, item := organizationOIDCClientsResource, organizationOIDCClientResource
	protocol, action := "OIDC", "oidc.application.publisher.update"
	save := "UPDATE oidc_clients SET publisher_domain_id=$1 WHERE client_id=$2 AND owner_organization_id=$3"
	if saml {
		collection, item = samlServiceProvidersResource, samlServiceProviderResource
		protocol, action = "SAML", "saml.serviceProvider.publisher.update"
		save = "UPDATE saml_service_providers SET publisher_domain_id=$1 WHERE id=$2 AND organization_id=$3"
	}
	owner, id := ParseKey[Organization](org), ParseRuntimeUUID(app)
	var displayName string
	read := func(db queryer) error {
		return storageError(db.QueryRow(ctx, `SELECT display_name,coalesce(domain_id::text,''),coalesce(name,'')
 FROM application_publishers WHERE organization_id=$1 AND application_id=$2 AND protocol=$3`,
			owner, id, protocol).Scan(&displayName, &result.DomainID, &result.Name))
	}
	if change == nil {
		if err := s.store.authorizeManagementRead(ctx, p, collection.require(actionList, org)); err != nil {
			return result, err
		}
		err := read(s.store.pool)
		return result, err
	}
	switch change.Operation {
	case "set":
		if !ParseKey[OrganizationDomain](change.DomainID).Valid() {
			return result, ErrInvalid
		}
	case "clear":
		if change.DomainID != "" {
			return result, ErrInvalid
		}
	default:
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, item.require(actionUpdate, org, app), organizationDomains.require(actionList, org)); err != nil {
			return err
		}
		if err := read(tx); err != nil {
			return err
		}
		if result.DomainID != change.ExpectedDomainID {
			return ErrConflict
		}
		if result.DomainID == change.DomainID {
			return nil
		}
		before := result
		result = PublisherDomain{DomainID: change.DomainID}
		key := OptionalKey[OrganizationDomain](change.DomainID)
		if key != nil {
			if err := tx.QueryRow(ctx, `SELECT name FROM organization_domains WHERE id=$1 AND organization_id=$2
 AND verified_at IS NOT NULL AND NOT suspended AND retired_at IS NULL`, key, owner).Scan(&result.Name); err != nil {
				return storageError(err)
			}
		}
		tag, err := tx.Exec(ctx, save, key, id, owner)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return managementEvent(ctx, tx, p, org, "", action, map[string]any{"id": app, "displayName": displayName, "publisherDomain": result}, map[string]any{"publisherDomain": before})
	})
	return result, err
}
