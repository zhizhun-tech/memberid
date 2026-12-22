package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// OIDCApplicationUse is the consumer's view of one registration.
type OIDCApplicationUse struct {
	ClientID            string  `json:"clientId"`
	DisplayName         string  `json:"displayName"`
	OwnerOrganizationID string  `json:"ownerOrganizationId"`
	OwnerName           string  `json:"ownerName"`
	PublisherDomain     string  `json:"publisherDomain,omitempty"`
	Enabled             bool    `json:"enabled"`
	Use                 string  `json:"use"`
	Policy              *string `json:"policy,omitempty"`
	SignInAllowed       *bool   `json:"signInAllowed,omitempty"`
	MemberAdmission     string  `json:"memberAdmission,omitempty"`
}

func (service *ManagementService) OIDCApplicationUses(ctx context.Context, principal Principal, organizationID, clientID string) ([]OIDCApplicationUse, error) {
	if !ValidID(organizationID, OrganizationKind) || clientID != "" && !validOIDCClientID(clientID) {
		return nil, ErrInvalid
	}
	if err := service.store.authorizeManagementRead(ctx, principal, organizationOIDCClientsResource.require(actionList, organizationID)); err != nil {
		return nil, err
	}
	rows, err := service.store.pool.Query(ctx, `WITH uses AS (
		SELECT c.client_id, c.display_name, o.id, o.`+currentFormat.organizationNameColumn()+` AS owner_name,
			coalesce((SELECT name FROM application_publishers WHERE application_id=c.client_id),''),c.enabled,
			CASE WHEN c.system OR (c.owner_organization_id=$1 AND p.policy IS NOT NULL) THEN 'included'
				WHEN e.client_id IS NOT NULL THEN 'enabled'
				WHEN c.published AND $2::uuid IS NOT NULL AND EXISTS (
                    SELECT 1 FROM application_withdrawals w WHERE w.organization_id=$1 AND w.application_id=c.client_id) THEN 'withdrawn'
				WHEN c.published THEN 'available' END AS use, p.policy, CASE WHEN p.policy IS NOT NULL THEN p.allowed AND c.enabled END AS sign_in_allowed,
			CASE WHEN p.policy IS NULL OR c.registration->'redirect_uris'->>0 IS NULL THEN ''
				WHEN a.selected THEN 'selected' ELSE 'all' END AS admission
		FROM oidc_clients c JOIN organizations o ON o.id=c.owner_organization_id
		LEFT JOIN oidc_application_enablements e ON e.client_id=c.client_id AND e.organization_id=$1
		LEFT JOIN oidc_organization_application_policies p ON p.client_id=c.client_id AND p.organization_id=$1
		LEFT JOIN member_admissions a ON a.client_id=c.client_id AND a.organization_id=$1
		WHERE c.registration->>'subjectKind'='member' AND ($2::uuid IS NULL OR c.client_id=$2)
	) SELECT * FROM uses WHERE use IS NOT NULL AND ($2::uuid IS NOT NULL OR use<>'available') ORDER BY display_name,client_id`, ParseKey[Organization](organizationID), OptionalKey[OIDCApplication](clientID))
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (OIDCApplicationUse, error) {
		var v OIDCApplicationUse
		err := row.Scan(ScanKey[OIDCApplication](&v.ClientID), &v.DisplayName, ScanKey[Organization](&v.OwnerOrganizationID), &v.OwnerName, &v.PublisherDomain, &v.Enabled, &v.Use, &v.Policy, &v.SignInAllowed, &v.MemberAdmission)
		return v, err
	})
	if err == nil && clientID != "" && len(items) == 0 {
		return nil, ErrNotFound
	}
	return items, err
}
