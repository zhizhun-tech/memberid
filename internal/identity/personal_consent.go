package identity

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// PersonalConsent exposes no credentials. A previously approved permission
// stays visible after withdrawal if the organization still covers it.
type PersonalConsent struct {
	ID, Name, ClientID, Recipient, Permission  string
	Offline, Organization, OrganizationOffline bool
}

func (s *Store) PersonalConsents(ctx context.Context, p Principal, org string) ([]PersonalConsent, error) {
	if p.kind != accountPrincipal {
		return nil, ErrForbidden
	}
	if err := authorizeAll(ctx, s.pool, p, memberConsentResource.require(actionList, org, p.memberID.String())); err != nil {
		return nil, err
	}
	reviews, err := currentConsentReviews(ctx, s.pool, org, "", p.memberID.String())
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `WITH previous AS (
 SELECT DISTINCT ON (client_id,scope_id,permission,CASE WHEN scope_id IS NULL THEN recipient END) *
 FROM oauth_personal_consents WHERE member_id=$1 AND organization_id=$2
 ORDER BY client_id,scope_id,permission,CASE WHEN scope_id IS NULL THEN recipient END,approved_order DESC)
 SELECT CASE WHEN p.withdrawn_order IS NULL THEN p.id::text ELSE '' END,c.display_name,c.client_id,
 coalesce(r.resource_uri,p.recipient),p.permission,p.offline,
 o.organization_id IS NOT NULL OR e.organization_id IS NOT NULL,coalesce(o.offline,false)
 FROM previous p JOIN oidc_clients c ON c.client_id=p.client_id
 LEFT JOIN oauth_api_scope_identities i ON i.id=p.scope_id
 LEFT JOIN oauth_api_resources r ON r.id=i.resource_id
 LEFT JOIN oauth_api_decisions d ON d.client_id=p.client_id AND d.organization_id=p.organization_id
 AND d.resource_id=i.resource_id AND d.authority='consumer' AND d.reviewed=ANY($3)
 LEFT JOIN oauth_organization_consents o ON o.client_id=d.client_id AND o.organization_id=d.organization_id
 AND o.scope_id=p.scope_id AND o.withdrawn_order IS NULL
 LEFT JOIN oidc_application_enablements e ON e.client_id=p.client_id AND e.organization_id=p.organization_id
 AND p.permission=$4 AND e.email_sharing='organization'
 WHERE (p.scope_id IS NULL OR NOT i.retired)
 AND (p.withdrawn_order IS NULL OR o.organization_id IS NOT NULL OR e.organization_id IS NOT NULL)
 ORDER BY c.display_name,c.client_id,p.recipient,p.permission`, p.memberID, ParseKey[Organization](org), reviews, ManagedEmailConsent)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var consents []PersonalConsent
	for rows.Next() {
		var c PersonalConsent
		if err := rows.Scan(&c.ID, &c.Name, ScanKey[OIDCApplication](&c.ClientID), &c.Recipient, &c.Permission, &c.Offline, &c.Organization, &c.OrganizationOffline); err != nil {
			return nil, err
		}
		consents = append(consents, c)
	}
	return consents, rows.Err()
}

func (s *Store) WithdrawOwnConsent(ctx context.Context, p Principal, org, id string) error {
	var client resourceKey[OIDCApplication]
	var permission, recipient string
	var offline bool
	organization := ParseKey[Organization](org)
	// Take the client lock before the session, matching token issuance. Target
	// the reviewed approval ID, so a resubmission cannot remove a new decision.
	lock := func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT c.client_id,a.permission,a.recipient,a.offline
 FROM oidc_clients c JOIN oauth_personal_consents a USING(client_id)
 WHERE a.id=$1 AND a.member_id=$2 AND a.organization_id=$3 FOR UPDATE OF c`,
			ParseRuntimeUUID(id), p.memberID, organization).Scan(&client, &permission, &recipient, &offline)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	return s.changeAccountAccess(ctx, p, org, memberConsentResource, actionDelete, lock, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `UPDATE oauth_personal_consents SET withdrawn_order=nextval('authentication_order')
 WHERE id=$1 AND member_id=$2 AND organization_id=$3 AND withdrawn_order IS NULL`, ParseRuntimeUUID(id), p.memberID, organization)
		if err != nil {
			return err
		}
		outcome := "alreadyWithdrawn"
		if result.RowsAffected() == 1 {
			outcome = "withdrawn"
			// API scopes can be independently covered or narrowed at use time.
			// Managed email can be omitted independently at UserInfo.
			if permission != ManagedEmailConsent && (!strings.Contains(permission, "/") || strings.HasPrefix(permission, "delegation/")) {
				if _, err := tx.Exec(ctx, `UPDATE oidc_grants SET revoked_at=statement_timestamp()
 WHERE member_id=$1 AND organization_id=$2 AND client_id=$3 AND revoked_at IS NULL
 AND data->'consent'->'recipients'->>($4::text)=$5`, p.memberID, organization, client, permission, recipient); err != nil {
					return err
				}
			}
		}
		return managementEvent(ctx, tx, p, org, p.memberID.String(), "member.consent.withdraw",
			map[string]any{"clientId": client.String(), "recipient": recipient, "permission": permission, "offline": offline, "outcome": outcome}, nil)
	})
}
