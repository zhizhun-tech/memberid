package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authorization"
)

// ApplicationConsents reports live consent intervals independently of
// declarations, current eligibility and token use.
type ApplicationConsents struct {
	OrganizationID   string               `json:"organizationId"`
	OrganizationName string               `json:"organizationName"`
	ClientID         string               `json:"clientId"`
	ClientName       string               `json:"clientName"`
	Source           string               `json:"source"`
	Items            []ApplicationConsent `json:"items"`
	NextAfter        string               `json:"nextAfter,omitempty"`
}

type ApplicationConsent struct {
	ResourceID   string `json:"resourceId"`
	ResourceName string `json:"resourceName"`
	ScopeID      string `json:"scopeId"`
	Permission   string `json:"permission"`
	Offline      bool   `json:"offline"`
	// The following fields are only populated for personal approvals.
	ConsentID            string `json:"consentId,omitempty"`
	MemberID             string `json:"memberId,omitempty"`
	MemberName           string `json:"memberName,omitempty"`
	OrganizationCoverage string `json:"organizationCoverage,omitempty"`
	Review               string `json:"review,omitempty"`
}

type ConsentWithdrawal struct {
	ConsentID      string `json:"consentId"`
	ExpectedReview string `json:"expectedReview"`
}

func (service *ManagementService) ApplicationConsents(ctx context.Context, principal Principal, org, client, source, after string) (ApplicationConsents, error) {
	var page ApplicationConsents
	if source != "organization" && source != "personal" || after != "" && !ParseRuntimeUUID(after).Valid {
		return page, ErrInvalid
	}
	err := pgx.BeginTxFunc(ctx, service.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		page, err = readApplicationConsents(ctx, tx, principal, org, client, source, after, "")
		return err
	})
	return page, err
}

func readApplicationConsents(ctx context.Context, tx pgx.Tx, principal Principal, org, client, source, after, target string) (ApplicationConsents, error) {
	page := ApplicationConsents{OrganizationID: org, ClientID: client, Source: source, Items: []ApplicationConsent{}}
	if principal.kind != memberPrincipal {
		return page, ErrForbidden
	}
	if !validOIDCClientID(client) || !ValidID(org, OrganizationKind) {
		return page, ErrInvalid
	}
	if err := authorizeAll(ctx, tx, principal, organizationOIDCClientsResource.require(actionList, org), membersResource.require(actionList, org)); err != nil {
		return page, err
	}
	organization, application := keyOf[Organization](org), keyOf[OIDCApplication](client)
	// Serialize withdrawal with issuance and Member self-service. Read the
	// decision in a fresh statement after acquiring the client lock.
	query := `SELECT o.display_name,c.display_name FROM oidc_clients c
 JOIN organizations o ON o.id=$1
 JOIN oidc_organization_application_policies e ON e.client_id=c.client_id AND e.organization_id=o.id
 WHERE c.client_id=$2 AND e.allowed AND NOT c.system AND c.registration->>'subjectKind'='member'`
	if target != "" {
		query += " FOR UPDATE OF c"
	}
	if err := tx.QueryRow(ctx, query, organization, application).Scan(&page.OrganizationName, &page.ClientName); err != nil {
		return page, storageError(err)
	}
	rows, err := tx.Query(ctx, `WITH approvals AS (
 SELECT c.scope_id AS cursor,c.scope_id,c.offline,NULL::uuid AS member_id FROM oauth_organization_consents c
 WHERE $3='organization' AND c.organization_id=$1 AND c.client_id=$2 AND c.withdrawn_order IS NULL
 UNION ALL
 SELECT c.id,c.scope_id,c.offline,c.member_id FROM oauth_personal_consents c
 WHERE $3='personal' AND c.organization_id=$1 AND c.client_id=$2 AND c.withdrawn_order IS NULL AND c.scope_id IS NOT NULL
 )
 SELECT a.cursor::text,r.id,r.display_name,i.id,i.name,a.offline,
 coalesce(m.id::text,''),coalesce(m.display_name,''),o.offline,o.approved_order
 FROM approvals a JOIN oauth_api_scope_identities i ON i.id=a.scope_id AND NOT i.retired
 JOIN oauth_api_resources r ON r.id=i.resource_id
 LEFT JOIN members m ON m.id=a.member_id AND m.organization_id=$1
 LEFT JOIN oauth_organization_consents o ON o.organization_id=$1 AND o.client_id=$2
  AND o.scope_id=i.id AND o.withdrawn_order IS NULL
 WHERE ($4::uuid IS NULL OR a.cursor>$4) AND ($5::uuid IS NULL OR a.cursor=$5)
 ORDER BY a.cursor LIMIT 21`, organization, application, source, ParseRuntimeUUID(after), ParseRuntimeUUID(target))
	if err != nil {
		return page, err
	}
	defer rows.Close()
	var cursor string
	for rows.Next() {
		if len(page.Items) == 20 {
			page.NextAfter = cursor
			break
		}
		var item ApplicationConsent
		var offline *bool
		var order *int64
		if err := rows.Scan(&cursor, ScanKey[APIResource](&item.ResourceID), &item.ResourceName, ScanKey[APIScope](&item.ScopeID), &item.Permission, &item.Offline, &item.MemberID, &item.MemberName, &offline, &order); err != nil {
			return page, err
		}
		if source == "personal" {
			item.ConsentID = cursor
			item.OrganizationCoverage = "none"
			if offline != nil {
				item.OrganizationCoverage = "online"
				if *offline {
					item.OrganizationCoverage = "offline"
				}
			}
			item.Review = reviewKey("withdraw personal consent", org, page.OrganizationName, client, page.ClientName, item, order)
		}
		page.Items = append(page.Items, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return page, err
	}
	action := actionGet
	if target != "" {
		action = actionUpdate
	}
	if len(page.Items) > 0 {
		requirements := make([]authorization.Requirement, 0, len(page.Items))
		for _, item := range page.Items {
			requirements = append(requirements, apiAccessResource.require(action, org, client, item.ResourceID))
		}
		if err := authorizeAll(ctx, tx, principal, requirements...); err != nil {
			return ApplicationConsents{}, err
		}
	}
	return page, nil
}

func (service *ManagementService) WithdrawApplicationConsent(ctx context.Context, principal Principal, org, client string, in ConsentWithdrawal) error {
	if !ParseRuntimeUUID(in.ConsentID).Valid || in.ExpectedReview == "" {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		page, err := readApplicationConsents(ctx, tx, principal, org, client, "personal", "", in.ConsentID)
		if err != nil {
			return err
		}
		if len(page.Items) != 1 || page.Items[0].Review != in.ExpectedReview {
			return ErrConflict
		}
		item := page.Items[0]
		result, err := tx.Exec(ctx, `UPDATE oauth_personal_consents SET withdrawn_order=nextval('authentication_order')
 WHERE id=$1 AND organization_id=$2 AND client_id=$3 AND member_id=$4 AND scope_id=$5 AND withdrawn_order IS NULL`,
			ParseRuntimeUUID(item.ConsentID), keyOf[Organization](org), keyOf[OIDCApplication](client), keyOf[Member](item.MemberID), keyOf[APIScope](item.ScopeID))
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return ErrConflict
		}
		return managementEvent(ctx, tx, principal, org, item.MemberID, "oauth.consent.withdraw",
			map[string]any{"clientId": client, "clientName": page.ClientName, "consentId": item.ConsentID, "resourceId": item.ResourceID, "scopeId": item.ScopeID, "permission": item.Permission, "offline": item.Offline, "organizationCoverage": item.OrganizationCoverage, "outcome": "withdrawn"}, nil)
	})
}
