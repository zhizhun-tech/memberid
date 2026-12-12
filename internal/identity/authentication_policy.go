package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// AuthenticationPolicy restricts how an eligible Member authenticates. Only
// the publisher's method names cross the organization boundary.
type AuthenticationPolicy struct {
	Methods             []string `json:"methods"`
	DingTalkProviderIDs []string `json:"dingTalkProviderIds,omitempty"`
	FeishuProviderIDs   []string `json:"feishuProviderIds,omitempty"`
	PublisherMethods    []string `json:"publisherMethods"`
}

func allMethods() []string {
	return []string{"password", "phone", "dingtalk", "feishu"}
}

func (p AuthenticationPolicy) Allows(method, providerID string) bool {
	if !slices.Contains(p.Methods, method) || !slices.Contains(p.PublisherMethods, method) {
		return false
	}
	switch method {
	case "dingtalk":
		return len(p.DingTalkProviderIDs) == 0 || slices.Contains(p.DingTalkProviderIDs, providerID)
	case "feishu":
		return len(p.FeishuProviderIDs) == 0 || slices.Contains(p.FeishuProviderIDs, providerID)
	case "password", "phone":
		return providerID == ""
	}
	return false
}

func readAuthenticationPolicy(ctx context.Context, db queryer, saml bool, org, app string, lock bool) (AuthenticationPolicy, bool, string, error) {
	// The parent lock serializes local edits with protocol issuance and withdrawal.
	sql := `SELECT c.display_name,coalesce(c.owner_organization_id=resource_uuid($1,'org'),false),c.authentication_policy->'publisherMethods',
 CASE WHEN c.owner_organization_id=resource_uuid($1,'org') THEN c.authentication_policy ELSE e.authentication_policy END
 FROM oidc_clients c LEFT JOIN oidc_application_enablements e ON e.client_id=c.client_id AND e.organization_id=resource_uuid($1,'org')
 WHERE c.client_id=resource_uuid($2,'app') AND NOT c.system AND c.registration->>'subjectKind'='member'
 AND ($1='' OR c.owner_organization_id=resource_uuid($1,'org') OR c.published AND e.activation_id IS NOT NULL)`
	if saml {
		sql = `SELECT coalesce(c.data->>'displayName',resource_id(c.id,'app')),coalesce(c.organization_id=resource_uuid($1,'org'),false),c.authentication_policy->'publisherMethods',
 CASE WHEN c.organization_id=resource_uuid($1,'org') THEN c.authentication_policy ELSE e.authentication_policy END
 FROM saml_service_providers c LEFT JOIN saml_application_enablements e ON e.service_provider_id=c.id AND e.organization_id=resource_uuid($1,'org')
 WHERE c.id=resource_uuid($2,'app') AND c.retired_at IS NULL
 AND ($1='' OR c.organization_id=resource_uuid($1,'org') OR e.activation_id IS NOT NULL)`
	}
	if lock {
		sql += " FOR UPDATE OF c"
	}
	var owner bool
	var displayName string
	var local *AuthenticationPolicy
	var published []string
	err := db.QueryRow(ctx, sql, org, app).Scan(&displayName, &owner, &published, &local)
	if err != nil {
		return AuthenticationPolicy{}, false, "", storageError(err)
	}
	if local == nil {
		local = &AuthenticationPolicy{Methods: allMethods()}
	}
	if published == nil {
		published = allMethods()
	}
	local.PublisherMethods = published
	return *local, owner, displayName, nil
}

func ApplicationAuthentication(ctx context.Context, db queryer, saml bool, org, app string) (AuthenticationPolicy, error) {
	policy, _, _, err := readAuthenticationPolicy(ctx, db, saml, org, app, false)
	if errors.Is(err, ErrNotFound) {
		return AuthenticationPolicy{}, ErrIneligible
	}
	return policy, err
}

func (s *ManagementService) ApplicationAuthentication(ctx context.Context, p Principal, saml bool, org, app string, input *AuthenticationPolicy) (AuthenticationPolicy, error) {
	var result AuthenticationPolicy
	if !ValidID(org, OrganizationKind) || !ValidID(app, ApplicationKind) {
		return result, ErrInvalid
	}
	collection, resource := organizationOIDCClientsResource, organizationOIDCClientResource
	if saml {
		collection, resource = samlServiceProvidersResource, samlServiceProviderResource
	}
	if input == nil {
		if err := s.store.authorizeManagementRead(ctx, p, collection.require(actionList, org)); err != nil {
			return result, err
		}
		policy, _, _, err := readAuthenticationPolicy(ctx, s.store.pool, saml, org, app, false)
		return policy, err
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, resource.require(actionSignInPolicyUpdate, org, app), providersResource.require(actionList, org)); err != nil {
			return err
		}
		before, owner, displayName, err := readAuthenticationPolicy(ctx, tx, saml, org, app, true)
		if err != nil {
			return err
		}
		result = *input
		if !owner && !slices.Equal(before.PublisherMethods, result.PublisherMethods) {
			return ErrForbidden
		}
		if err := result.validate(ctx, tx, org); err != nil {
			return err
		}
		if slices.Equal(before.Methods, result.Methods) && slices.Equal(before.PublisherMethods, result.PublisherMethods) && slices.Equal(before.DingTalkProviderIDs, result.DingTalkProviderIDs) && slices.Equal(before.FeishuProviderIDs, result.FeishuProviderIDs) {
			return nil
		}
		sql := `UPDATE oidc_clients SET authentication_policy=$1 WHERE client_id=resource_uuid($2,'app') AND owner_organization_id=resource_uuid($3,'org')`
		action := "oidc.application.authentication.update"
		if saml {
			action = "saml.serviceProvider.authentication.update"
			sql = `UPDATE saml_service_providers SET authentication_policy=$1 WHERE id=resource_uuid($2,'app') AND organization_id=resource_uuid($3,'org')`
		}
		stored := result
		if !owner {
			stored.PublisherMethods = nil
			sql = `UPDATE oidc_application_enablements SET authentication_policy=$1 WHERE client_id=resource_uuid($2,'app') AND organization_id=resource_uuid($3,'org')`
			if saml {
				sql = `UPDATE saml_application_enablements SET authentication_policy=$1 WHERE service_provider_id=resource_uuid($2,'app') AND organization_id=resource_uuid($3,'org')`
			}
		}
		tag, err := tx.Exec(ctx, sql, stored, app, org)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return managementEvent(ctx, tx, p, org, "", action, map[string]any{"id": app, "displayName": displayName, "authentication": result}, map[string]any{"authentication": before})
	})
	return result, err
}

func (p AuthenticationPolicy) validate(ctx context.Context, tx pgx.Tx, org string) error {
	for _, methods := range [][]string{p.Methods, p.PublisherMethods} {
		if len(methods) == 0 || len(methods) > 4 {
			return ErrInvalid
		}
		for i, m := range methods {
			if !validFactorType(m) || slices.Contains(methods[:i], m) {
				return ErrInvalid
			}
		}
	}
	for method, ids := range map[string][]string{"dingtalk": p.DingTalkProviderIDs, "feishu": p.FeishuProviderIDs} {
		if ids == nil {
			continue
		}
		if len(ids) == 0 || !slices.Contains(p.Methods, method) {
			return ErrInvalid
		}
		for i, id := range ids {
			if !validProviderID(id) || slices.Contains(ids[:i], id) {
				return ErrInvalid
			}
		}
		var count int
		sql := "SELECT count(*) FROM dingtalk_applications WHERE organization_id=resource_uuid($1,'org') AND provider_id::text=ANY($2)"
		if method == "feishu" {
			sql = "SELECT count(*) FROM feishu_applications WHERE organization_id=resource_uuid($1,'org') AND provider_id::text=ANY($2)"
		}
		if err := tx.QueryRow(ctx, sql, org, ids).Scan(&count); err != nil {
			return err
		}
		if count != len(ids) {
			return ErrInvalid
		}
	}
	return nil
}
