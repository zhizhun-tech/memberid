package identity

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// GrantScopeEvaluator applies the issuer checks inside the authorized read snapshot.
type GrantScopeEvaluator func(context.Context, pgx.Tx, string) ([]string, error)

var ErrGrantEvidenceUnavailable = errors.New("grant evidence unavailable")

func (s ManagementService) WithGrantScopeEvaluator(check GrantScopeEvaluator) *ManagementService {
	s.grantScopes = check
	return &s
}

type GrantResourceScopes struct {
	ResourceID               string   `json:"resourceId"`
	DisplayName              string   `json:"displayName"`
	Original                 []string `json:"original"`
	Usable                   []string `json:"usable"`
	RequiresNewAuthorization []string `json:"requiresNewAuthorization"`
	Ineligible               []string `json:"ineligible"`
}

type MemberGrantScopeView struct {
	Status    string                `json:"status"`
	Resources []GrantResourceScopes `json:"resources"`
}

func (s *ManagementService) MemberGrantScopes(ctx context.Context, p Principal, org, member, id string) (MemberGrantScopeView, error) {
	var view MemberGrantScopeView
	if !p.management() {
		return view, ErrForbidden
	}
	key := ParseRuntimeUUID(id)
	if !key.Valid {
		return view, ErrInvalid
	}
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, p, memberResource.require(actionGet, org, member), memberGrantsResource.require(actionList, org, member), organizationOIDCClientsResource.require(actionList, org), groupsResource.require(actionList, org)); err != nil {
			return err
		}
		var client string
		var scopes []string
		err := tx.QueryRow(ctx, `SELECT g.client_id,g.data->'scopes',`+memberGrantState+`
 FROM oidc_grants g JOIN authentication_sessions s ON s.id=g.session_id
 WHERE g.id=$1 AND g.organization_id=$2 AND g.member_id=$3`, key, ParseKey[Organization](org), ParseKey[Member](member)).Scan(ScanKey[OIDCApplication](&client), &scopes, &view.Status)
		if err != nil {
			return storageError(err)
		}
		if view.Status != "active" {
			return nil
		}
		if scopes == nil {
			view.Status = "unavailable"
			return nil
		}
		byID := map[string][]string{}
		var ids []string
		for _, token := range scopes {
			resource, name, ok := strings.Cut(token, "/")
			if !ok || !ParseKey[APIResource](resource).Valid() {
				continue
			}
			if _, seen := byID[resource]; !seen {
				if err := authorizeAll(ctx, tx, p, apiAccessResource.require(actionGet, org, client, resource)); err != nil {
					return err
				}
				ids = append(ids, resource)
			}
			byID[resource] = append(byID[resource], name)
		}
		view.Status = "checked"
		view.Resources = []GrantResourceScopes{}
		if len(ids) == 0 {
			return nil
		}
		if s.grantScopes == nil {
			return errors.New("grant scope evaluator unavailable")
		}
		effective, err := s.grantScopes(ctx, tx, id)
		if errors.Is(err, ErrGrantEvidenceUnavailable) {
			view = MemberGrantScopeView{Status: "unavailable"}
			return nil
		}
		if errors.Is(err, ErrIneligible) {
			view = MemberGrantScopeView{Status: "ineligible"}
			return nil
		}
		if err != nil {
			return err
		}
		for _, resource := range ids {
			r := GrantResourceScopes{ResourceID: resource, Original: byID[resource], Usable: []string{}, RequiresNewAuthorization: []string{}, Ineligible: []string{}}
			var enabled bool
			if err := tx.QueryRow(ctx, "SELECT display_name,enabled FROM oauth_api_resources WHERE id=$1", ParseKey[APIResource](resource)).Scan(&r.DisplayName, &enabled); err != nil {
				return err
			}
			if !enabled {
				r.Ineligible = r.Original
				view.Resources = append(view.Resources, r)
				continue
			}
			// Ignore past losses only for explaining why a scope was filtered.
			// Only the issuer projection can mark a permission usable.
			current, err := EligibleAPIScopes(ctx, tx, org, client, resource, member, r.Original, math.MaxInt64)
			if err != nil {
				return err
			}
			for _, name := range r.Original {
				switch {
				case slices.Contains(effective, resource+"/"+name):
					r.Usable = append(r.Usable, name)
				case slices.Contains(current, name):
					r.RequiresNewAuthorization = append(r.RequiresNewAuthorization, name)
				default:
					r.Ineligible = append(r.Ineligible, name)
				}
			}
			view.Resources = append(view.Resources, r)
		}
		return nil
	})
	if err != nil {
		return MemberGrantScopeView{}, err
	}
	return view, nil
}
