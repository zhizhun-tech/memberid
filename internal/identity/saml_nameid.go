package identity

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type SAMLNameIDMapping struct {
	OwnerOrganizationID string    `json:"ownerOrganizationId"`
	OrganizationID      string    `json:"organizationId"`
	ServiceProviderID   string    `json:"serviceProviderId"`
	MemberID            string    `json:"memberId"`
	Value               string    `json:"value"`
	NameIDFormat        string    `json:"nameIdFormat"`
	Source              string    `json:"source"`
	CreatedBy           string    `json:"createdBy"`
	CreatedAt           time.Time `json:"createdAt"`
}

func validLegacyNameID(value string) bool {
	return validText(value, 256) && value == strings.TrimSpace(value) && !strings.ContainsAny(value, "\ufffe\uffff")
}

func readSAMLNameIDMapping(ctx context.Context, db queryer, organizationID, serviceProviderID, memberID string) (SAMLNameIDMapping, error) {
	result := SAMLNameIDMapping{OrganizationID: organizationID, ServiceProviderID: serviceProviderID, MemberID: memberID}
	err := db.QueryRow(ctx, `SELECT s.organization_id,n.value,s.data->>'nameIdFormat',n.source,n.created_by,n.created_at
 FROM saml_name_ids n JOIN saml_service_providers s ON s.id=n.service_provider_id
 JOIN members m ON m.id=n.member_id
 WHERE m.organization_id=$1 AND s.id=$2 AND n.member_id=$3`, keyOf[Organization](organizationID), keyOf[SAMLServiceProvider](serviceProviderID), keyOf[Member](memberID)).
		Scan(ScanKey[Organization](&result.OwnerOrganizationID), &result.Value, &result.NameIDFormat, &result.Source, &result.CreatedBy, &result.CreatedAt)
	return result, storageError(err)
}

// InspectSAMLNameID is operator-only and never allocates an absent mapping.
func (store *Store) InspectSAMLNameID(ctx context.Context, principal Principal, organizationID, serviceProviderID, memberID string) (SAMLNameIDMapping, error) {
	if principal.kind != operatorPrincipal {
		return SAMLNameIDMapping{}, ErrForbidden
	}
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) || !validSAMLServiceProviderID(serviceProviderID) {
		return SAMLNameIDMapping{}, ErrInvalid
	}
	return readSAMLNameIDMapping(ctx, store.pool, organizationID, serviceProviderID, memberID)
}

// AllocateSAMLNameID is the operator entry point. Organization administrators
// use the enrolled application in their own management scope.
func (store *Store) AllocateSAMLNameID(ctx context.Context, principal Principal, organizationID, serviceProviderID, memberID string) (SAMLNameIDMapping, error) {
	if !principal.installation() {
		return SAMLNameIDMapping{}, ErrForbidden
	}
	return store.allocateSAMLNameID(ctx, principal, organizationID, serviceProviderID, memberID)
}

func (store *Store) allocateSAMLNameID(ctx context.Context, principal Principal, organizationID, serviceProviderID, memberID string) (SAMLNameIDMapping, error) {
	var result SAMLNameIDMapping
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) || !validSAMLServiceProviderID(serviceProviderID) {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, samlNameIDResource.require(actionCreate, organizationID, memberID, serviceProviderID)); err != nil {
			return err
		}
		// Serialize the absent mapping with issuance, legacy import and withdrawal.
		sp, err := readSAMLProvider(tx.QueryRow(ctx, selectSAMLProvider+" WHERE id=$1 FOR UPDATE", ParseKey[SAMLServiceProvider](serviceProviderID)))
		if err != nil {
			return err
		}
		if sp.Retired || !sp.Enabled || !principal.installation() && sp.OrganizationID == organizationID {
			return ErrNotFound
		}
		if _, err := sp.OrganizationActivation(ctx, tx, organizationID); err != nil {
			if errors.Is(err, ErrIneligible) {
				return ErrNotFound
			}
			return err
		}
		if err := LockMemberOrganization(ctx, tx, organizationID); err != nil {
			return storageError(err)
		}
		var factorID string
		err = tx.QueryRow(ctx, "SELECT f.id"+eligibleBindings+" AND m.organization_id=$1 AND m.id=$2 LIMIT 1", ParseKey[Organization](organizationID), ParseKey[Member](memberID)).Scan(ScanKey[Factor](&factorID))
		if err != nil {
			return storageError(err)
		}
		if _, err := LockSAMLMemberEvidence(ctx, tx, organizationID, memberID, factorID); err != nil {
			return err
		}
		result, err = readSAMLNameIDMapping(ctx, tx, organizationID, serviceProviderID, memberID)
		if err == nil {
			if result.Source != "generated" {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		actor, err := principal.auditID()
		if err != nil {
			return err
		}
		if _, err = insertGeneratedNameID(ctx, tx, serviceProviderID, organizationID, memberID, actor); err != nil {
			return err
		}
		result, err = readSAMLNameIDMapping(ctx, tx, organizationID, serviceProviderID, memberID)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, organizationID, memberID, "saml.nameId.allocate", map[string]string{"serviceProviderId": sp.ID, "displayName": sp.DisplayName, "ownerOrganizationId": sp.OrganizationID, "nameIdFormat": sp.NameIDFormat}, nil)
	})
	if err != nil {
		return SAMLNameIDMapping{}, err
	}
	return result, nil
}

// EnrolledNameID is the consumer console view. A missing value lets the
// administrator confirm the exact local Member before reserving an identifier.
type EnrolledNameID struct {
	DisplayName  string `json:"displayName"`
	NameIDFormat string `json:"nameIdFormat"`
	Value        string `json:"value"`
}

func (service *ManagementService) InspectSAMLNameID(ctx context.Context, principal Principal, organizationID, serviceProviderID, memberID string) (EnrolledNameID, error) {
	var result EnrolledNameID
	if principal.kind != memberPrincipal {
		return result, ErrForbidden
	}
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) || !validSAMLServiceProviderID(serviceProviderID) {
		return result, ErrInvalid
	}
	if err := service.store.authorizeManagementRead(ctx, principal, samlNameIDResource.require(actionGet, organizationID, memberID, serviceProviderID)); err != nil {
		return result, err
	}
	err := service.store.pool.QueryRow(ctx, `SELECT m.display_name,s.data->>'nameIdFormat',COALESCE(n.value,'')
 FROM saml_application_enablements e
 JOIN saml_service_providers s ON s.id=e.service_provider_id
 JOIN members m ON m.organization_id=e.organization_id
 LEFT JOIN saml_name_ids n ON n.service_provider_id=s.id AND n.member_id=m.id
 WHERE e.organization_id=$1 AND s.id=$2 AND m.id=$3 AND s.organization_id<>$1
 AND s.retired_at IS NULL AND s.data @> '{"enabled":true}'`, ParseKey[Organization](organizationID), ParseKey[SAMLServiceProvider](serviceProviderID), ParseKey[Member](memberID)).Scan(&result.DisplayName, &result.NameIDFormat, &result.Value)
	return result, storageError(err)
}

func (service *ManagementService) AllocateSAMLNameID(ctx context.Context, principal Principal, organizationID, serviceProviderID, memberID string) (SAMLNameIDMapping, error) {
	if principal.kind != memberPrincipal {
		return SAMLNameIDMapping{}, ErrForbidden
	}
	return service.store.allocateSAMLNameID(ctx, principal, organizationID, serviceProviderID, memberID)
}

// ProvisionSAMLNameID establishes a legacy value before any allocation for this
// pair. No replacement, deletion, reassignment or caller-selected actor exists.
// Legacy values use unspecified; persistent identifiers remain random pseudonyms.
func (store *Store) ProvisionSAMLNameID(ctx context.Context, principal Principal, organizationID, serviceProviderID, memberID, value string, revision int64) (SAMLNameIDMapping, error) {
	var result SAMLNameIDMapping
	if principal.kind != operatorPrincipal {
		return result, ErrForbidden
	}
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) || !validSAMLServiceProviderID(serviceProviderID) || !validLegacyNameID(value) || revision < 1 {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		// Same lock order as SP configuration and issuance: SP before Member.
		sp, err := readSAMLProvider(tx.QueryRow(ctx, selectSAMLProvider+" WHERE organization_id=$1 AND id=$2 FOR UPDATE", ParseKey[Organization](organizationID), ParseKey[SAMLServiceProvider](serviceProviderID)))
		if err != nil {
			return err
		}
		if sp.Retired || sp.Revision != revision {
			return ErrConflict
		}
		if sp.NameIDFormat != "unspecified" {
			return ErrInvalid
		}
		var id string
		if err := tx.QueryRow(ctx, "SELECT id FROM members WHERE organization_id=$1 AND id=$2 FOR SHARE", keyOf[Organization](organizationID), keyOf[Member](memberID)).Scan(ScanKey[Member](&id)); err != nil {
			return storageError(err)
		}
		current, err := readSAMLNameIDMapping(ctx, tx, organizationID, serviceProviderID, memberID)
		if err == nil {
			if current.Source != "legacy" || current.Value != value {
				return ErrConflict
			}
			result = current
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		actor, err := principal.auditID()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO saml_name_ids(service_provider_id,member_id,value,source,created_by) VALUES($1,$2,$3,'legacy',$4)", keyOf[SAMLServiceProvider](serviceProviderID), keyOf[Member](memberID), value, actor); err != nil {
			return storageError(err)
		}
		result, err = readSAMLNameIDMapping(ctx, tx, organizationID, serviceProviderID, memberID)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, organizationID, memberID, "saml.nameId.provision", result, nil)
	})
	if err != nil {
		return SAMLNameIDMapping{}, err
	}
	return result, nil
}
