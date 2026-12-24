package oidcprovider

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// Classify a bearer by a journal match, never by decoding unsigned claims.
// An ordinary Member token continues through the established provider.
func (s *Service) routeServiceControl(w http.ResponseWriter, r *http.Request, id, secret string) bool {
	digest := sha256.Sum256([]byte(r.PostForm.Get("token")))
	var found bool
	if err := s.store.Database().QueryRow(r.Context(), "SELECT EXISTS(SELECT FROM service_tokens WHERE token_digest=$1)", digest[:]).Scan(&found); err != nil {
		op.RequestError(w, r, oidc.ErrServerError(), nil)
		return true
	}
	if found {
		s.basicServiceRequest(w, r, id, secret)
	}
	return found
}

func (s *Service) serviceTokenControl(w http.ResponseWriter, r *http.Request, client authenticatedClient) {
	ctx := r.Context()
	raw := r.PostForm.Get("token")
	if raw == "" {
		op.RequestError(w, r, oidc.ErrInvalidRequest(), nil)
		return
	}
	for name := range r.PostForm {
		switch name {
		case "token", "token_type_hint", "client_id", "client_assertion", "client_assertion_type":
		default:
			op.RequestError(w, r, oidc.ErrInvalidRequest(), nil)
			return
		}
	}
	digest := sha256.Sum256([]byte(raw))
	var api identity.APIResource
	var issued []string
	err := pgx.BeginFunc(ctx, s.store.Database(), func(tx pgx.Tx) error {
		if err := client.proof().LockServiceUse(ctx, tx, client.id); err != nil {
			return serviceStateError(err, oidc.ErrInvalidClient())
		}
		id := identity.ParseRuntimeUUID(client.id)
		if r.URL.Path == "/oauth/revoke" {
			_, err := tx.Exec(ctx, `UPDATE service_tokens SET revoked_at=clock_timestamp()
 WHERE token_digest=$1 AND client_id=$2 AND revoked_at IS NULL`, digest[:], id)
			return err
		}
		// Before URI-qualified responses, the stored permissions were the issued names.
		err := tx.QueryRow(ctx, `SELECT r.id,r.resource_uri,r.enabled,r.scopes,
 coalesce(t.decisions->'issuedScopes',to_jsonb(t.permissions))
 FROM service_tokens t JOIN oauth_api_resources r ON r.id=t.resource_id
 WHERE t.token_digest=$1 AND t.client_id=$2`, digest[:], id).Scan(
			identity.ScanKey[identity.APIResource](&api.ID), &api.ResourceURI, &api.Enabled, &api.Scopes, &issued)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		if errors.Is(err, oidc.ErrInvalidClient()) {
			op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
		} else {
			op.RequestError(w, r, oidc.ErrServerError(), nil)
		}
		return
	}
	if r.URL.Path == "/oauth/revoke" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if api.ID != "" {
		claims, _, err := s.activeAPIClaims(ctx, raw, api)
		if err == nil {
			info := apiIntrospection(claims, false, 0)
			info["scope"] = strings.Join(issued, " ")
			oidchttp.MarshalJSON(w, info)
			return
		}
		if errors.Is(err, oidc.ErrServerError()) {
			op.RequestError(w, r, err, nil)
			return
		}
	}
	oidchttp.MarshalJSON(w, map[string]bool{"active": false})
}

func (c *apiAccessClaims) servicePath() identity.ServicePath {
	path := identity.ServicePath{OrganizationID: c.OrganizationID, ClientID: c.ClientID, BindingID: c.Service.BindingID, Use: "application"}
	if path.BindingID != "" {
		path.Use = "host"
	} else if c.Service.Kind == "serviceAccount" {
		path.Use = "account"
	}
	return path
}

func (s *Service) checkServiceRecord(ctx context.Context, raw string, c *apiAccessClaims, resource string) error {
	digest := sha256.Sum256([]byte(raw))
	path := c.servicePath()
	return pgx.BeginTxFunc(ctx, s.store.Database(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var version string
		var scopes []string
		var delegated bool
		var policy string
		err := tx.QueryRow(ctx, `SELECT t.path_version,t.permissions,t.delegation_id IS NOT NULL,coalesce(t.continuing_policy_id::text,'') FROM service_tokens t
 LEFT JOIN service_keys k ON k.id=t.key_id WHERE t.id=$1 AND t.token_digest=$2 AND t.organization_id=$3 AND t.client_id=$4
 AND t.resource_id=$5 AND t.actor_id=$6 AND t.binding_id IS NOT DISTINCT FROM $7 AND t.revoked_at IS NULL
 AND t.expires_at>$8 AND (t.key_id IS NULL OR NOT k.compromised)`,
			identity.ParseRuntimeUUID(c.JWTID), digest[:], identity.ParseKey[identity.Organization](path.OrganizationID),
			identity.ParseRuntimeUUID(path.ClientID), identity.ParseKey[identity.APIResource](resource), identity.ParseRuntimeUUID(c.Service.Subject),
			identity.OptionalKey[identity.TrustBinding](path.BindingID), s.now()).Scan(&version, &scopes, &delegated, &policy)
		if err != nil {
			return serviceStateError(err, errAPIJWT)
		}
		if (policy != "") != (c.TokenUse == continuingUse) || delegated != (c.TokenUse == "delegated") || localAPIScopes(scopes) != c.Scope {
			return errAPIJWT
		}
		if policy != "" {
			a, err := identity.AuthorizeContinuing(ctx, tx, policy, c.ClientID, c.Subject, resource, c.Presentation, scopes, s.now(), 0)
			if errors.Is(err, identity.ErrContinuingScope) || errors.Is(err, identity.ErrContinuingTarget) {
				return errAPIJWT
			}
			if err != nil {
				return serviceStateError(err, errAPIJWT)
			}
			if a.Version != version || a.Subject.ServicePath != path || a.Subject.ID != c.Service.Subject || a.Subject.Kind != c.Service.Kind {
				return errAPIJWT
			}
			return nil
		}
		if delegated {
			actor, err := identity.ResolveServiceSubject(ctx, tx, path)
			if err != nil {
				return serviceStateError(err, errAPIJWT)
			}
			if actor.ID != c.Service.Subject || actor.Kind != c.Service.Kind || version != actor.Version {
				return errAPIJWT
			}
			return nil
		}
		current, err := identity.ReadServiceAuthorization(ctx, tx, path, resource, scopes)
		if err != nil {
			return serviceStateError(err, errAPIJWT)
		}
		if current.Version != version || current.Subject.ID != c.Subject || current.Subject.Kind != c.Service.Kind {
			return errAPIJWT
		}
		return nil
	})
}
