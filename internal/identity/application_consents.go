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

// Older installations can have unclosed approvals from a previous activation.
// Check each decision's enrollment binding before pagination, including when
// reporting independent organization coverage for a personal approval.
func currentConsentReviews(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, org, client, member string) ([]string, error) {
	organization := keyOf[Organization](org)
	rows, err := db.Query(ctx, `SELECT d.resource_id,d.client_id,d.reviewed,
 r.access_revision,ro.lifecycle_revision,c.recipient_revision,co.lifecycle_revision,
 o.lifecycle_revision,coalesce(e.activation_id::text,''),coalesce(rd.binding_revision::text,''),coalesce(cd.binding_revision::text,'')
 FROM oauth_api_decisions d JOIN organizations o ON o.id=d.organization_id
 JOIN oidc_organization_application_policies e USING (organization_id,client_id)
 JOIN oauth_api_resources r ON r.id=d.resource_id JOIN organizations ro ON ro.id=r.owner_organization_id
 JOIN oidc_clients c ON c.client_id=d.client_id JOIN organizations co ON co.id=c.owner_organization_id
 LEFT JOIN oauth_api_decisions rd ON rd.resource_id=d.resource_id AND rd.client_id=d.client_id AND rd.organization_id=ro.id AND rd.authority='resource'
 LEFT JOIN oauth_api_decisions cd ON cd.resource_id=d.resource_id AND cd.client_id=d.client_id AND cd.organization_id=co.id AND cd.authority='client'
 WHERE d.organization_id=$1 AND d.authority='consumer' AND d.preauthorized AND e.allowed
 AND ($2::uuid IS NULL OR d.client_id=$2) AND ($3::uuid IS NULL OR EXISTS (
 SELECT FROM oauth_personal_consents p WHERE p.member_id=$3 AND p.organization_id=$1 AND p.client_id=d.client_id AND p.scope_id=ANY(d.scope_ids)))`,
		organization, OptionalKey[OIDCApplication](client), OptionalKey[Member](member))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var reviews []string
	for rows.Next() {
		p := apiPolicy{consumerID: &organization}
		if err := rows.Scan(&p.apiID, &p.applicationID, &p.consumer.Reviewed, &p.resourceRevision, &p.resourceLifecycle,
			&p.clientRevision, &p.clientLifecycle, &p.consumerLifecycle, &p.activation, &p.resource.BindingRevision, &p.client.BindingRevision); err != nil {
			return nil, err
		}
		if p.consumer.Reviewed == p.consumerKey() {
			reviews = append(reviews, p.consumer.Reviewed)
		}
	}
	return reviews, rows.Err()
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
	reviews, err := currentConsentReviews(ctx, tx, org, client, "")
	if err != nil {
		return page, err
	}
	rows, err := tx.Query(ctx, `WITH coverage AS (
 SELECT c.* FROM oauth_organization_consents c JOIN oauth_api_decisions d USING (organization_id,client_id,resource_id)
 WHERE c.organization_id=$1 AND c.client_id=$2 AND c.withdrawn_order IS NULL AND d.authority='consumer' AND d.reviewed=ANY($6)
 ), approvals AS (
 SELECT c.scope_id AS cursor,c.scope_id,c.offline,NULL::uuid AS member_id FROM coverage c WHERE $3='organization'
 UNION ALL
 SELECT c.id,c.scope_id,c.offline,c.member_id FROM oauth_personal_consents c
 WHERE $3='personal' AND c.organization_id=$1 AND c.client_id=$2 AND c.withdrawn_order IS NULL AND c.scope_id IS NOT NULL
 )
 SELECT a.cursor::text,r.id,r.display_name,i.id,i.name,a.offline,
 coalesce(m.id::text,''),coalesce(m.display_name,''),o.offline,o.approved_order
 FROM approvals a JOIN oauth_api_scope_identities i ON i.id=a.scope_id AND NOT i.retired
 JOIN oauth_api_resources r ON r.id=i.resource_id
 LEFT JOIN members m ON m.id=a.member_id AND m.organization_id=$1
 LEFT JOIN coverage o ON o.scope_id=i.id
 WHERE ($4::uuid IS NULL OR a.cursor>$4) AND ($5::uuid IS NULL OR a.cursor=$5)
 ORDER BY a.cursor LIMIT 21`, organization, application, source, ParseRuntimeUUID(after), ParseRuntimeUUID(target), reviews)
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
