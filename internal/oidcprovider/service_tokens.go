package oidcprovider

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func serviceSelection(form url.Values) bool {
	return form.Has("memberid_service") || form.Has("memberid_binding") || form.Has("memberid_delegation")
}

type serviceRequest struct {
	client authenticatedClient
	path   identity.ServicePath
}

func (s *Service) basicServiceRequest(w http.ResponseWriter, r *http.Request, id, secret string) {
	client := authenticatedClient{}
	ctx := context.WithValue(r.Context(), authenticatedClientKey{}, &client)
	if _, err := s.storage.ClientCredentials(ctx, id, secret); err != nil {
		op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
		return
	}
	s.serviceRequest(w, r, client)
}

// Keep application-only and Member authority on distinct request paths.
// A malformed selector must never reach a legacy grant handler.
func (s *Service) serviceRequest(w http.ResponseWriter, r *http.Request, client authenticatedClient) {
	form := r.PostForm
	if r.URL.Path != "/oauth/token" {
		s.serviceTokenControl(w, r, client)
		return
	}
	path := identity.ServicePath{OrganizationID: form.Get("memberid_organization"), ClientID: client.id, Use: form.Get("memberid_service"), BindingID: form.Get("memberid_binding")}
	if !identity.ParseKey[identity.Organization](path.OrganizationID).Valid() ||
		(path.Use != "application" && path.Use != "account" && path.Use != "host") ||
		(path.Use == "host") != form.Has("memberid_binding") || path.Use == "host" && !identity.ParseKey[identity.TrustBinding](path.BindingID).Valid() {
		op.RequestError(w, r, oidc.ErrInvalidRequest(), nil)
		return
	}
	req := serviceRequest{client, path}
	var response any
	var err error
	switch form.Get("grant_type") {
	case "client_credentials":
		response, err = s.issueServiceToken(r.Context(), req, form)
	case string(oidc.GrantTypeTokenExchange):
		// The standard exchange decoder receives only the exchange fields.
		clean := r.Clone(r.Context())
		for _, key := range []string{"client_id", "client_assertion", "client_assertion_type", "memberid_service", "memberid_binding", "memberid_organization", "memberid_delegation"} {
			clean.PostForm.Del(key)
		}
		response, err = s.exchangeWithActor(clean, form.Get("memberid_delegation"), "", &req)
	default:
		err = oidc.ErrInvalidRequest()
	}
	if err != nil {
		var protocol *oidc.Error
		if !errors.As(err, &protocol) {
			protocol = oidc.ErrServerError()
		}
		op.RequestError(w, r, protocol, nil)
		return
	}
	oidchttp.MarshalJSON(w, response)
}

func (s *Service) issueServiceToken(ctx context.Context, req serviceRequest, form url.Values) (*oidc.AccessTokenResponse, error) {
	for field := range form {
		switch field {
		case "client_id", "client_assertion", "client_assertion_type", "grant_type", "memberid_organization", "memberid_service", "memberid_binding", "resource", "scope":
		default:
			return nil, oidc.ErrInvalidRequest()
		}
	}
	var response oidc.AccessTokenResponse
	err := pgx.BeginFunc(ctx, s.store.Database(), func(tx pgx.Tx) error {
		if err := req.client.proof().LockServiceUse(ctx, tx, req.client.id); err != nil {
			return serviceStateError(err, oidc.ErrInvalidClient())
		}
		selection, err := singleAPIRequest(ctx, tx, form["resource"], strings.Split(form.Get("scope"), " "))
		if err != nil {
			return err
		}
		scopes := selection.Scopes
		resource, _ := apiScope(scopes[0])
		a, err := identity.ReadServiceAuthorization(ctx, tx, req.path, resource, scopes)
		if err != nil {
			return serviceStateError(err, oidc.ErrInvalidScope())
		}
		now := s.now().Truncate(time.Second)
		expiry := now.Add(directAccessLifetime)
		id := newID()
		c := apiAccessClaims{TokenClaims: oidc.TokenClaims{
			Issuer: s.configuration.Issuer, Subject: a.Subject.ID, Audience: []string{a.Resource.ID}, ClientID: req.client.id,
			JWTID: id, IssuedAt: oidc.FromTime(now), NotBefore: oidc.FromTime(now), Expiration: oidc.FromTime(expiry)},
			TokenUse: "service", OrganizationID: req.path.OrganizationID, Scope: localAPIScopes(scopes),
			Service: &apiServiceActor{Kind: a.Subject.Kind, Subject: a.Subject.ID, BindingID: req.path.BindingID}}
		if !c.validAPIActor(a.Resource, true) {
			return oidc.ErrInvalidRequest()
		}
		signed, err := s.signAPIClaims(c)
		if err != nil {
			return err
		}
		issued := selection.responseScopes()
		record := issuedServiceToken{request: req, tokenID: id, raw: signed, actor: a.Subject.ID, resource: resource, scopes: scopes,
			version: a.Version, decisions: map[string]any{"permissions": a.Revisions, "issuedScopes": issued}, issued: now, expiry: expiry}
		if err = record.save(ctx, tx); err != nil {
			return err
		}
		sent := s.now()
		if !canIssue(sent, expiry) {
			return oidc.ErrServerError()
		}
		response = oidc.AccessTokenResponse{AccessToken: signed, TokenType: oidc.BearerToken, ExpiresIn: uint64(expiry.Unix() - sent.Unix()), Scope: issued}
		return nil
	})
	return &response, err
}

func serviceStateError(err, denied error) error {
	if errors.Is(grantEligibilityError(err), oidc.ErrInvalidGrant()) {
		return denied
	}
	return oidc.ErrServerError()
}

type issuedServiceToken struct {
	request                                serviceRequest
	tokenID, raw, actor, resource, version string
	member, original, source, delegation   string
	continuing                             string
	scopes                                 []string
	decisions                              any
	issued, expiry                         time.Time
}

// Store attribution and the exact decision generations in the issuance
// transaction. Retain neither the raw JWT nor authentication material.
func (t issuedServiceToken) save(ctx context.Context, tx pgx.Tx) error {
	// A scheduled key retirement may have elapsed while waiting for the
	// source grant and sign-in locks.
	if err := t.request.client.proof().Check(ctx, tx, t.request.client.id); err != nil {
		return serviceStateError(err, oidc.ErrInvalidClient())
	}
	digest := sha256.Sum256([]byte(t.raw))
	p := t.request.path
	_, err := tx.Exec(ctx, `INSERT INTO service_tokens(id,token_digest,organization_id,resource_id,client_id,key_id,actor_id,binding_id,
 path_version,permissions,decisions,member_id,initiating_client_id,source_id,delegation_id,issued_at,expires_at,continuing_policy_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		identity.ParseRuntimeUUID(t.tokenID), digest[:], identity.ParseKey[identity.Organization](p.OrganizationID), identity.ParseKey[identity.APIResource](t.resource),
		identity.ParseRuntimeUUID(p.ClientID), identity.OptionalKey[identity.ServiceKey](t.request.client.keyID),
		identity.ParseRuntimeUUID(t.actor), identity.OptionalKey[identity.TrustBinding](p.BindingID), t.version, t.scopes, t.decisions,
		identity.OptionalKey[identity.Member](t.member), identity.OptionalKey[identity.OIDCApplication](t.original),
		identity.OptionalKey[identity.APIResource](t.source), identity.OptionalKey[identity.APIDelegation](t.delegation), t.issued, t.expiry, identity.OptionalKey[identity.ContinuingPolicy](t.continuing))
	return err
}
