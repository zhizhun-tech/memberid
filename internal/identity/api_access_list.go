package identity

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

type APIAccessEntry struct {
	ClientID          string        `json:"clientId"`
	ClientName        string        `json:"clientName"`
	ResourceID        string        `json:"resourceId"`
	DisplayName       string        `json:"displayName"`
	ApplicationPaused bool          `json:"applicationPaused,omitempty"`
	ResourceEnabled   bool          `json:"resourceEnabled"`
	ResourceDeleted   bool          `json:"resourceDeleted,omitempty"`
	Decisions         []APIDecision `json:"decisions"`
	WithdrawnScopes   []string      `json:"withdrawnScopes,omitempty"`
}

// Defaults alone do not create a relationship. Keep a deliberate empty
// override, a targeted offer, or an enrolled organization's visible declaration.
func (v APIAccessReview) listed(authority string) bool {
	if authority != "" && !slices.ContainsFunc(v.Decisions, func(d APIDecision) bool { return d.Authority == authority }) {
		return false
	}
	if len(v.Selected) > 0 || len(v.WithdrawnScopes) > 0 {
		return true
	}
	for _, d := range v.Decisions {
		switch d.Authority {
		case "resource":
			if !d.UseDefaults {
				return true
			}
		case "client":
			if v.ClientRestricted || len(d.Scopes) > 0 {
				return true
			}
		case "consumer":
			if len(d.Scopes) > 0 {
				return true
			}
		}
	}
	return false
}

func (service *ManagementService) ListAPIAccess(ctx context.Context, principal Principal, org, q, authority, after string) (Page[APIAccessEntry], error) {
	page := Page[APIAccessEntry]{Items: []APIAccessEntry{}}
	if principal.kind != memberPrincipal {
		return page, ErrForbidden
	}
	client, resource, _ := strings.Cut(after, ":")
	if !ValidID(org, OrganizationKind) || q != "" && !validText(q, 128) ||
		!slices.Contains([]string{"", "resource", "client", "consumer"}, authority) ||
		after != "" && (!ValidID(client, ApplicationKind) || !ValidID(resource, APIResourceKind)) {
		return page, ErrInvalid
	}
	err := pgx.BeginTxFunc(ctx, service.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		actor, err := principal.currentManagementActor(ctx, tx)
		if err != nil {
			return err
		}
		permissions := managementPermissions(actor)
		if err := checkManagementPermissions(permissions, organizationOIDCClientsResource.require(actionList, org), membersResource.require(actionList, org), groupsResource.require(actionList, org)); err != nil {
			return err
		}

		// Restrict candidates before search. Never join other consumers' decisions.
		// Apply the same live review as the editor before counting a row for paging.
		const batch = 32
		type pair struct{ Client, Resource string }
		for {
			rows, err := tx.Query(ctx, `SELECT DISTINCT d.client_id,d.resource_id FROM oauth_api_decisions d
 JOIN oidc_clients c ON c.client_id=d.client_id
 JOIN oauth_api_resources r ON r.id=d.resource_id
 LEFT JOIN oidc_organization_application_policies e ON e.client_id=c.client_id AND e.organization_id=$1
 WHERE ((d.authority='resource' AND d.organization_id=r.owner_organization_id AND NOT d.use_defaults
          AND (r.owner_organization_id=$1 OR c.owner_organization_id=$1))
     OR (d.authority='client' AND d.organization_id=c.owner_organization_id AND cardinality(d.scopes)>0
          AND (c.owner_organization_id=$1 OR e.allowed))
     OR (d.authority='consumer' AND d.organization_id=$1 AND e.allowed))
 AND ($2::uuid IS NULL OR (d.client_id,d.resource_id)>($2,$3))
 AND ($4='' OR c.client_id::text=$4 OR r.id::text=$4 OR strpos(lower(c.display_name),lower($4))>0 OR strpos(lower(r.display_name),lower($4))>0)
 ORDER BY d.client_id,d.resource_id LIMIT $5`, keyOf[Organization](org), OptionalKey[OIDCApplication](client), OptionalKey[APIResource](resource), q, batch)
			if err != nil {
				return storageError(err)
			}
			pairs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[pair])
			if err != nil {
				return storageError(err)
			}
			for _, ids := range pairs {
				client, resource = ids.Client, ids.Resource
				if err := checkManagementPermissions(permissions, apiAccessResource.require(actionGet, org, client, resource)); err != nil {
					return err
				}
				policy, err := readReviewPolicy(ctx, tx, org, client, resource)
				if errors.Is(err, ErrNotFound) {
					continue
				}
				if err != nil {
					return err
				}
				v, err := policy.review()
				if errors.Is(err, ErrNotFound) {
					continue
				}
				if err != nil {
					return err
				}
				if !v.listed(authority) {
					continue
				}
				if len(page.Items) == 20 {
					last := page.Items[19]
					page.NextAfter = last.ClientID + ":" + last.ResourceID
					return nil
				}
				page.Items = append(page.Items, APIAccessEntry{
					ClientID: client, ClientName: v.ClientName, ResourceID: resource, DisplayName: v.DisplayName,
					ApplicationPaused: v.ApplicationPaused, ResourceEnabled: v.ResourceEnabled, ResourceDeleted: v.ResourceDeleted,
					Decisions: v.Decisions, WithdrawnScopes: v.WithdrawnScopes,
				})
			}
			if len(pairs) < batch {
				return nil
			}
		}
	})
	return page, err
}
