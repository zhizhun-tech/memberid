package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// ApplicationPermissionSet separates static configuration from decisions
// made by the acting organization. Neither is evidence of token use.
type ApplicationPermissionSet struct {
	ResourceID        string     `json:"resourceId"`
	DisplayName       string     `json:"displayName"`
	ResourceURI       string     `json:"resourceUri"`
	Enabled           bool       `json:"enabled"`
	ApplicationPaused bool       `json:"applicationPaused,omitempty"`
	ResourceDeleted   bool       `json:"resourceDeleted,omitempty"`
	ClientRestricted  bool       `json:"clientRestricted"`
	Scopes            []APIScope `json:"scopes"`
	Declared          []string   `json:"declared"`
	Approved          []string   `json:"approved"`
	Preauthorized     bool       `json:"preauthorized"`
	WithdrawnScopes   []string   `json:"withdrawnScopes,omitempty"`
	OfflineConsent    bool       `json:"offlineConsent"`
}

func (service *ManagementService) ApplicationPermissions(ctx context.Context, principal Principal, org, client, after string) (Page[ApplicationPermissionSet], error) {
	page := Page[ApplicationPermissionSet]{Items: []ApplicationPermissionSet{}}
	if principal.kind != memberPrincipal {
		return page, ErrForbidden
	}
	if !validOIDCClientID(client) || after != "" && !ValidID(after, APIResourceKind) {
		return page, ErrInvalid
	}
	err := pgx.BeginTxFunc(ctx, service.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, principal, organizationOIDCClientsResource.require(actionList, org)); err != nil {
			return err
		}
		return readApplicationPermissions(ctx, tx, principal, org, client, after, &page)
	})
	return page, err
}

// The configuration check reads the same declarations and decisions in
// its own snapshot, including the acting organization's withdrawals.
func readApplicationPermissions(ctx context.Context, tx pgx.Tx, principal Principal, org, client, after string, page *Page[ApplicationPermissionSet]) error {
	var ids []string
	err := tx.QueryRow(ctx, `SELECT ARRAY(
   SELECT DISTINCT d.resource_id FROM oauth_api_decisions d
   WHERE d.client_id=c.client_id AND cardinality(d.scopes)>0
    AND ((d.authority='client' AND d.organization_id=c.owner_organization_id) OR
     (d.authority='consumer' AND d.organization_id=$1))
    AND ($3::uuid IS NULL OR d.resource_id>$3) ORDER BY d.resource_id)
   FROM oidc_clients c LEFT JOIN oidc_organization_application_policies e ON e.client_id=c.client_id AND e.organization_id=$1
   WHERE c.client_id=$2 AND `+reviewableClient+` AND NOT c.system AND c.registration->>'subjectKind'='member'
    AND c.registration->'redirect_uris'->>0 IS NOT NULL AND (c.owner_organization_id=$1 OR e.allowed)`,
		keyOf[Organization](org), keyOf[OIDCApplication](client), OptionalKey[APIResource](after)).Scan(&ids)
	if err != nil {
		return storageError(err)
	}
	for _, id := range ids {
		if err := authorizeAll(ctx, tx, principal, apiAccessResource.require(actionGet, org, client, id)); err != nil {
			return err
		}
		p, err := readReviewPolicy(ctx, tx, org, client, id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if !p.enrolled && org != p.ClientOwnerID {
			continue
		}
		declared := p.client.current(p.clientKey())
		var approved []string
		if p.enrolled {
			approved = p.consumer.current(p.consumerKey())
		}
		item := ApplicationPermissionSet{ResourceID: id, DisplayName: p.DisplayName, ResourceURI: p.ResourceURI, Enabled: p.ResourceEnabled, ClientRestricted: !p.usesDefaults(),
			ApplicationPaused: p.ApplicationPaused, ResourceDeleted: p.ResourceDeleted,
			Declared: []string{}, Approved: []string{}}
		offered := p.offered()
		for _, scope := range p.Available {
			if !slices.Contains(offered, scope.Name) {
				continue
			}
			requested, accepted := slices.Contains(declared, scope.Name), slices.Contains(approved, scope.Name)
			if requested {
				item.Declared = append(item.Declared, scope.Name)
			}
			if accepted {
				item.Approved = append(item.Approved, scope.Name)
			}
			if requested || accepted {
				item.Scopes = append(item.Scopes, scope)
				if p.enrolled && slices.Contains(p.consumer.WithdrawnIDs, scope.ID) {
					item.WithdrawnScopes = append(item.WithdrawnScopes, scope.Name)
				}
			}
		}
		if len(item.Scopes) == 0 {
			continue
		}
		if len(page.Items) == 20 {
			page.NextAfter = page.Items[19].ResourceID
			break
		}
		item.Preauthorized = len(item.Approved) > 0 && p.consumer.Preauthorized
		item.OfflineConsent = item.Preauthorized && p.consumer.OfflineConsent && p.OfflineEligible
		page.Items = append(page.Items, item)
	}
	return nil
}
