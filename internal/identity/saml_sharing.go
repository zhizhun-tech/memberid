package identity

import (
	"bytes"
	"cmp"
	"context"
	"encoding/pem"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

const (
	SAMLOwnerOnly = "ownerOnly"
	SAMLSelected  = "selected"
	SAMLOpen      = "open"
)

func (sp *SAMLServiceProvider) normalizeEnrollment() {
	if sp.EnrollmentMode == "" {
		sp.EnrollmentMode = SAMLOwnerOnly
		if sp.Published {
			sp.EnrollmentMode = SAMLOpen
		}
	}
	sp.Published = sp.EnrollmentMode == SAMLOpen || sp.EnrollmentMode == SAMLSelected
}

func (sp SAMLServiceProvider) validateEnrollment() error {
	switch sp.EnrollmentMode {
	case "", SAMLOwnerOnly, SAMLOpen:
		if len(sp.ApprovedOrganizationIDs) != 0 {
			return ErrInvalid
		}
	case SAMLSelected:
		for i, id := range sp.ApprovedOrganizationIDs {
			if id == sp.OrganizationID || !ValidID(id, OrganizationKind) || slices.Contains(sp.ApprovedOrganizationIDs[:i], id) {
				return ErrInvalid
			}
		}
	default:
		return ErrInvalid
	}
	return nil
}

// Only shared sign-in requirements affect every pending request.
func (sp SAMLServiceProvider) sameLoginPolicy(other SAMLServiceProvider) bool {
	return sp.Enabled == other.Enabled && sp.Retired == other.Retired &&
		sp.ACSURL == other.ACSURL &&
		sp.NameIDFormat == other.NameIDFormat && sp.Preauthorized == other.Preauthorized &&
		sp.AllowMissingUsername == other.AllowMissingUsername &&
		sp.AllowUnsignedRequests == other.AllowUnsignedRequests &&
		slices.EqualFunc(sp.SigningCertificates, other.SigningCertificates, sameSigningCertificate)
}

// Registration validation has already checked the certificate and key.
// The SP verifier uses the DER bytes, independent of PEM line wrapping.
func sameSigningCertificate(a, b string) bool {
	left, _ := pem.Decode([]byte(a))
	right, _ := pem.Decode([]byte(b))
	return left != nil && right != nil && bytes.Equal(left.Bytes, right.Bytes)
}

func (sp SAMLServiceProvider) allowsConsumer(id string) bool {
	return sp.EnrollmentMode == SAMLOpen ||
		sp.EnrollmentMode == SAMLSelected && slices.Contains(sp.ApprovedOrganizationIDs, id)
}

// The registration lock serializes list replacement, enrollment and issuance.
// Retained enrollments keep their activation IDs. A revoked one never returns.
func (sp SAMLServiceProvider) replaceApprovals(ctx context.Context, tx pgx.Tx, key resourceKey[SAMLServiceProvider]) error {
	if _, err := tx.Exec(ctx, `DELETE FROM saml_organization_approvals
		WHERE service_provider_id=$1 AND organization_id <>ALL($2::uuid[])`, key, ParseKeys[Organization](sp.ApprovedOrganizationIDs)); err != nil {
		return err
	}
	if sp.EnrollmentMode == SAMLSelected {
		if _, err := tx.Exec(ctx, `INSERT INTO saml_organization_approvals(service_provider_id,organization_id)
			SELECT $1,x FROM unnest($2::uuid[]) x ON CONFLICT DO NOTHING`, key, ParseKeys[Organization](sp.ApprovedOrganizationIDs)); err != nil {
			return err
		}
	}
	if sp.EnrollmentMode != SAMLOpen {
		_, err := tx.Exec(ctx, `DELETE FROM saml_application_enablements e WHERE service_provider_id=$1
			AND (organization_id<>$2 OR $3)
			AND NOT EXISTS (SELECT 1 FROM saml_organization_approvals a
				WHERE a.service_provider_id=e.service_provider_id AND a.organization_id=e.organization_id)`, key, keyOf[Organization](sp.OrganizationID), sp.Retired)
		return err
	}
	return nil
}

func (sp SAMLServiceProvider) LoginOrganizationID() string {
	if sp.Published {
		return ""
	}
	return sp.OrganizationID
}

// OrganizationActivation identifies the uninterrupted enrollment selected for this login.
func (sp SAMLServiceProvider) OrganizationActivation(ctx context.Context, db queryer, organizationID string) (string, error) {
	if organizationID == sp.OrganizationID {
		return "", nil
	}
	if !sp.allowsConsumer(organizationID) {
		return "", ErrIneligible
	}
	var activation string
	err := db.QueryRow(ctx, "SELECT activation_id::text FROM saml_application_enablements WHERE service_provider_id=$1 AND organization_id=$2", ParseKey[SAMLServiceProvider](sp.ID), ParseKey[Organization](organizationID)).Scan(&activation)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrIneligible
	}
	return activation, err
}

func (sp SAMLServiceProvider) CheckActivation(ctx context.Context, db queryer, organizationID, expected string) error {
	current, err := sp.OrganizationActivation(ctx, db, organizationID)
	if err == nil && current != expected {
		return ErrIneligible
	}
	return err
}

func (service *ManagementService) ChangeSAMLUse(ctx context.Context, principal Principal, organizationID, id string, change SAMLUseChange) error {
	return service.store.ChangeSAMLUse(ctx, principal, organizationID, id, change)
}

func (store *Store) SetSAMLEnablement(ctx context.Context, principal Principal, organizationID, id string, enabled bool) error {
	return store.ChangeSAMLUse(ctx, principal, organizationID, id, SAMLUseChange{Enabled: &enabled})
}

// Both the consumer transition and final assertion issuance lock the registration.
func (store *Store) ChangeSAMLUse(ctx context.Context, principal Principal, organizationID, id string, change SAMLUseChange) error {
	if !ValidID(organizationID, OrganizationKind) || !validSAMLServiceProviderID(id) ||
		change.Enabled == nil || !validSAMLAttributes(change.Attributes) || change.ExpectedRevision < 0 ||
		((change.Attributes != nil || change.Mappings != nil) && !*change.Enabled) || (change.ExpectedRevision != 0 && change.Attributes == nil) {
		return ErrInvalid
	}
	enabled := *change.Enabled
	change.Attributes = slices.Clone(change.Attributes)
	change.Mappings = slices.Clone(change.Mappings)
	slices.Sort(change.Attributes)
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, samlServiceProviderResource.require("enablement.update", organizationID, id)); err != nil {
			return err
		}
		sp, err := readSAMLProvider(tx.QueryRow(ctx, selectSAMLProvider+" WHERE id=$1 FOR UPDATE", ParseKey[SAMLServiceProvider](id)))
		if err != nil {
			return err
		}
		if sp.Retired || sp.OrganizationID != organizationID && !sp.allowsConsumer(organizationID) {
			return ErrNotFound
		}
		if err := sp.checkMappings(ctx, tx, organizationID, change.Mappings); err != nil {
			return err
		}
		if change.ExpectedRevision > 0 {
			return sp.updateDisclosure(ctx, tx, principal, organizationID, change)
		}
		if sp.OrganizationID == organizationID {
			return ErrNotFound
		}
		query := "DELETE FROM saml_application_enablements WHERE service_provider_id=$1 AND organization_id=$2"
		args := []any{keyOf[SAMLServiceProvider](id), keyOf[Organization](organizationID)}
		explicit := change.Attributes != nil
		if enabled {
			if !sp.Enabled {
				return ErrConflict
			}
			query = "INSERT INTO saml_application_enablements(service_provider_id,organization_id,attributes) VALUES($1,$2,$3) ON CONFLICT DO NOTHING"
			if change.Attributes == nil {
				change.Attributes = defaultSAMLAttributes()
			}
			args = append(args, change.Attributes)
		}
		tag, err := tx.Exec(ctx, query, args...)
		if err == nil && explicit && tag.RowsAffected() == 0 {
			var same bool
			if err := tx.QueryRow(ctx, "SELECT attributes=$3 FROM saml_application_enablements WHERE service_provider_id=$1 AND organization_id=$2", args...).Scan(&same); err != nil {
				return storageError(err)
			}
			if !same {
				return ErrConflict
			}
		}
		if err == nil && change.Mappings != nil {
			if tag.RowsAffected() == 0 {
				var old []SAMLMapping
				if err := tx.QueryRow(ctx, `SELECT `+localMappings+` FROM saml_application_enablements e
				 WHERE service_provider_id=$1 AND organization_id=$2`, args[:2]...).Scan(&old); err != nil {
					return err
				}
				if !slices.Equal(old, change.Mappings) {
					return ErrConflict
				}
			} else if err := sp.replaceMappings(ctx, tx, organizationID, change.Mappings); err != nil {
				return err
			}
		}
		if err != nil || tag.RowsAffected() == 0 {
			return storageError(err)
		}
		if err := recordEnrollmentChange(ctx, tx, keyOf[Organization](organizationID), keyOf[SAMLServiceProvider](id), enabled); err != nil {
			return err
		}
		// Invalidate stale editors even if the organization rejoins before
		// they save. Other organizations keep their pending sign-ins.
		if !enabled {
			if _, err := tx.Exec(ctx, "DELETE FROM member_admissions WHERE client_id=$1 AND organization_id=$2", keyOf[SAMLServiceProvider](id), keyOf[Organization](organizationID)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM saml_username_templates WHERE service_provider_id=$1 AND organization_id=$2`,
				keyOf[SAMLServiceProvider](id), keyOf[Organization](organizationID)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE saml_service_providers SET revision=revision+1,
                data=jsonb_set(data,'{revision}',to_jsonb(revision+1))
                WHERE id=$1`, ParseKey[SAMLServiceProvider](id)); err != nil {
				return err
			}
			// The owner sees which organization withdrew, without disclosing
			// that organization's administrator. Its own audit identifies the caller.
			if template := sp.UsernameTemplates[organizationID]; template != "" {
				if err := recordManagementEvent(ctx, tx, managementEventActor{id: organizationID}, sp.OrganizationID, "", "saml.serviceProvider.usernameTemplate.withdraw",
					map[string]any{"id": id, "displayName": sp.DisplayName, "revision": sp.Revision + 1},
					map[string]any{"usernameTemplates": SAMLUsernameTemplates{organizationID: template}, "revision": sp.Revision}); err != nil {
					return err
				}
			}
		}
		return managementEvent(ctx, tx, principal, organizationID, "", "saml.serviceProvider.enablement.update", map[string]any{
			"id": id, "displayName": sp.DisplayName, "ownerOrganizationId": sp.OrganizationID, "enabled": enabled, "attributes": change.Attributes, "mappings": auditedMappings(change.Mappings),
		}, map[string]any{"enabled": !enabled})
	})
}

type SAMLApplicationUse struct {
	AdditionalOutputs   map[string]string `json:"additionalOutputs,omitempty"`
	ApplicationID       string            `json:"applicationId"`
	DisplayName         string            `json:"displayName"`
	OwnerOrganizationID string            `json:"ownerOrganizationId"`
	OwnerName           string            `json:"ownerName"`
	PublisherDomain     string            `json:"publisherDomain,omitempty"`
	Enabled             bool              `json:"enabled"`
	Use                 string            `json:"use"`
	MemberAdmission     string            `json:"memberAdmission,omitempty"`
	Disclosure          *SAMLDisclosure   `json:"disclosure,omitempty"`
}

func (service *ManagementService) SAMLApplicationUses(ctx context.Context, principal Principal, organizationID, id string) ([]SAMLApplicationUse, error) {
	if !ValidID(organizationID, OrganizationKind) || id != "" && !validSAMLServiceProviderID(id) {
		return nil, ErrInvalid
	}
	if err := service.store.authorizeManagementRead(ctx, principal, samlServiceProvidersResource.require(actionList, organizationID)); err != nil {
		return nil, err
	}
	rows, err := service.store.pool.Query(ctx, `SELECT s.id,COALESCE(s.data->>'displayName',''),o.id,o.`+currentFormat.organizationNameColumn()+`,
		coalesce((SELECT name FROM application_publishers WHERE application_id=s.id),''),(s.data->>'enabled')::boolean,
		CASE WHEN s.organization_id=$1 THEN 'included' WHEN e.activation_id IS NOT NULL THEN 'enabled'
		     WHEN EXISTS (SELECT 1 FROM application_withdrawals w
                          WHERE w.organization_id=$1 AND w.application_id=s.id) THEN 'withdrawn' ELSE 'available' END,
 CASE WHEN s.organization_id<>$1 AND e.activation_id IS NULL THEN '' WHEN a.selected THEN 'selected' ELSE 'all' END,
 CASE WHEN e.activation_id IS NOT NULL THEN jsonb_build_object('attributes',e.attributes,'revision',e.disclosure_revision,'mappings',`+localMappings+`) END,
 s.data->'additionalOutputs'
		FROM saml_service_providers s JOIN organizations o ON o.id=s.organization_id
		LEFT JOIN saml_application_enablements e ON e.service_provider_id=s.id AND e.organization_id=$1
		LEFT JOIN member_admissions a ON a.client_id=s.id AND a.organization_id=$1
 WHERE s.retired_at IS NULL AND ($2::uuid IS NULL OR s.id=$2) AND
		(s.organization_id=$1 OR (s.data @> '{"published":true}' AND ($2::uuid IS NOT NULL OR e.activation_id IS NOT NULL)
		 AND (COALESCE(s.data->>'enrollmentMode','open')='open' OR
		      (s.data->>'enrollmentMode'='selected' AND EXISTS (SELECT 1 FROM saml_organization_approvals a
		        WHERE a.service_provider_id=s.id AND a.organization_id=$1))))) ORDER BY s.id`, ParseKey[Organization](organizationID), OptionalKey[SAMLServiceProvider](id))
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (SAMLApplicationUse, error) {
		var v SAMLApplicationUse
		err := row.Scan(ScanKey[SAMLServiceProvider](&v.ApplicationID), &v.DisplayName, ScanKey[Organization](&v.OwnerOrganizationID), &v.OwnerName, &v.PublisherDomain, &v.Enabled, &v.Use, &v.MemberAdmission, &v.Disclosure, &v.AdditionalOutputs)
		v.DisplayName = cmp.Or(v.DisplayName, v.ApplicationID)
		return v, err
	})
	if err == nil && id != "" && len(items) == 0 {
		return nil, ErrNotFound
	}
	// Sort the presented names, retaining UUID order for ties.
	slices.SortStableFunc(items, func(a, b SAMLApplicationUse) int {
		return cmp.Compare(a.DisplayName, b.DisplayName)
	})
	return items, err
}
