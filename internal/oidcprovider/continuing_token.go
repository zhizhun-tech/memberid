package oidcprovider

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/identity"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const (
	continuingGrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	continuingUse       = "continuingDelegation"
)

type continuingAssertion struct {
	Issuer       string `json:"iss"`
	Subject      string `json:"sub"`
	Audience     string `json:"aud"`
	ID           string `json:"jti"`
	Issued       int64  `json:"iat"`
	NotBefore    int64  `json:"nbf"`
	Expires      int64  `json:"exp"`
	Policy       string `json:"policyId"`
	Resource     string `json:"resource"`
	Scope        string `json:"scope"`
	Presentation string `json:"presentation"`
}

func (c continuingAssertion) current(now time.Time) bool {
	return c.Issued > 0 && c.Issued <= c.NotBefore && c.NotBefore <= now.Unix() && now.Unix() < c.Expires && c.Expires-c.Issued <= 60
}

// The grant issuer is not a separately authenticated HTTP client. Only
// consult the local registry using the unverified issuer and key selector.
func (s *Service) verifyContinuing(ctx context.Context, raw string) (authenticatedClient, continuingAssertion, error) {
	var client authenticatedClient
	var c continuingAssertion
	header, _, ok := strings.Cut(raw, ".")
	decoded, err := base64.RawURLEncoding.DecodeString(header)
	if !ok || err != nil || !json.Valid(decoded) || !exactObject(decoded, []string{"alg", "typ", "kid"}) {
		return client, c, oidc.ErrInvalidGrant()
	}
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(token.Headers) != 1 || token.Headers[0].ExtraHeaders[jose.HeaderType] != "memberid-delegation+jwt" {
		return client, c, oidc.ErrInvalidGrant()
	}
	var selector struct {
		Issuer string `json:"iss"`
	}
	if token.UnsafeClaimsWithoutVerification(&selector) != nil {
		return client, c, oidc.ErrInvalidGrant()
	}
	client = authenticatedClient{id: selector.Issuer, keyID: token.Headers[0].KeyID}
	der, _, err := s.store.ServiceAssertionKey(ctx, client.id, client.keyID)
	if err != nil {
		return client, c, serviceStateError(err, oidc.ErrInvalidGrant())
	}
	public, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return client, c, oidc.ErrServerError()
	}
	var rawClaims json.RawMessage
	if token.Claims(public, &c, &rawClaims) != nil || !json.Valid(rawClaims) ||
		!exactObject(rawClaims, []string{"iss", "sub", "aud", "jti", "iat", "nbf", "exp", "policyId", "resource", "scope", "presentation"}) ||
		c.Issuer != client.id || c.Audience != s.configuration.Issuer || !c.current(s.now()) || len(c.ID) > 128 || strings.TrimSpace(c.ID) == "" ||
		!identity.ParseKey[identity.Member](c.Subject).Valid() || !identity.ParseKey[identity.ContinuingPolicy](c.Policy).Valid() ||
		c.Resource == "" || c.Scope == "" || c.Presentation != "browser" && c.Presentation != "backend" {
		return client, c, oidc.ErrInvalidGrant()
	}
	// Reserve outside issuance so denial cannot make an assertion reusable.
	if err := s.store.ConsumeAssertion(ctx, client.id, client.keyID, c.ID, time.Unix(c.Expires, 0)); err != nil {
		return client, c, serviceStateError(err, oidc.ErrInvalidGrant())
	}
	return client, c, nil
}

func (s *Service) continuingToken(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if len(form) != 4 || len(r.Header.Values("Authorization")) != 0 || form.Get("assertion") == "" || !form.Has("resource") || !form.Has("scope") {
		op.RequestError(w, r, oidc.ErrInvalidRequest(), nil)
		return
	}
	client, c, err := s.verifyContinuing(r.Context(), form.Get("assertion"))
	var response oidc.AccessTokenResponse
	if err == nil {
		response, err = s.issueContinuing(r.Context(), client, c, form)
	}
	if err != nil {
		var protocol *oidc.Error
		if errors.Is(err, oidc.ErrInvalidClient()) {
			protocol = oidc.ErrInvalidGrant()
		} else if !errors.As(err, &protocol) {
			protocol = oidc.ErrServerError()
		}
		op.RequestError(w, r, protocol, nil)
		return
	}
	oidchttp.MarshalJSON(w, response)
}

func (s *Service) issueContinuing(ctx context.Context, client authenticatedClient, c continuingAssertion, form url.Values) (oidc.AccessTokenResponse, error) {
	var response oidc.AccessTokenResponse
	if len(form["resource"]) != 1 || form.Get("resource") != c.Resource {
		return response, oidc.ErrInvalidTarget()
	}
	signed, requested := strings.Split(c.Scope, " "), strings.Split(form.Get("scope"), " ")
	slices.Sort(signed)
	slices.Sort(requested)
	if !slices.Equal(signed, requested) || slices.ContainsFunc(requested, func(s string) bool { return !qualifiedName(s) }) {
		return response, oidc.ErrInvalidScope()
	}
	event := authevent.Event{Type: "oidc.grant.issue", EventID: authevent.NewID(), OccurredAt: s.now().UTC(), RequestID: authevent.FromContext(ctx).RequestID,
		ClientID: client.id, Actor: authevent.Actor{Kind: "client", ID: client.id}}
	err := pgx.BeginFunc(ctx, s.store.Database(), func(tx pgx.Tx) error {
		if err := client.proof().LockServiceUse(ctx, tx, client.id); err != nil {
			return serviceStateError(err, oidc.ErrInvalidGrant())
		}
		selection, err := singleAPIRequest(ctx, tx, form["resource"], requested)
		if err != nil {
			return err
		}
		resource, _ := apiScope(selection.Scopes[0])
		a, err := identity.AuthorizeContinuing(ctx, tx, c.Policy, c.Issuer, c.Subject, resource, c.Presentation, selection.Scopes, s.now(), c.Issued)
		switch {
		case errors.Is(err, identity.ErrContinuingScope):
			return oidc.ErrInvalidScope()
		case errors.Is(err, identity.ErrContinuingTarget):
			return oidc.ErrInvalidTarget()
		case err != nil:
			return serviceStateError(err, oidc.ErrInvalidGrant())
		}
		now := s.now().Truncate(time.Second)
		expiry := now.Add(delegationLifetime)
		if !a.Deadline.IsZero() && a.Deadline.Before(expiry) {
			expiry = a.Deadline.Truncate(time.Second)
		}
		if !c.current(now) || !expiry.After(now) {
			return oidc.ErrInvalidGrant()
		}
		actor := a.Subject
		claims := apiAccessClaims{TokenClaims: oidc.TokenClaims{
			Issuer: s.configuration.Issuer, Subject: c.Subject, Audience: []string{resource}, ClientID: client.id,
			JWTID: newID(), IssuedAt: oidc.FromTime(now), NotBefore: oidc.FromTime(now), Expiration: oidc.FromTime(expiry)},
			TokenUse: continuingUse, OrganizationID: actor.OrganizationID, Scope: localAPIScopes(selection.Scopes), Presentation: c.Presentation,
			Service: &apiServiceActor{Kind: actor.Kind, Subject: actor.ID, BindingID: actor.BindingID}}
		claims.Actor = &oidc.ActorClaims{Issuer: claims.Issuer, Subject: actor.ID}
		if !claims.validAPIActor(identity.APIResource{ID: resource}, true) {
			return oidc.ErrInvalidGrant()
		}
		raw, err := s.signAPIClaims(claims)
		if err != nil {
			return err
		}
		issued := selection.responseScopes()
		record := issuedServiceToken{request: serviceRequest{client, actor.ServicePath}, tokenID: claims.JWTID, raw: raw, actor: actor.ID, resource: resource,
			member: c.Subject, continuing: c.Policy, scopes: selection.Scopes, version: a.Version, issued: now, expiry: expiry,
			decisions: map[string]any{"issuedScopes": issued, "grants": a.Decisions, "presentation": c.Presentation}}
		if err := record.save(ctx, tx); err != nil {
			return err
		}
		sent := s.now()
		if !c.current(sent) || !sent.Before(expiry) {
			return oidc.ErrInvalidGrant()
		}
		event.OrganizationID, event.MemberID, event.EventID = actor.OrganizationID, c.Subject, claims.JWTID
		event.TargetResourceID, event.DelegationID = resource, c.Policy
		response = oidc.AccessTokenResponse{AccessToken: raw, TokenType: oidc.BearerToken, ExpiresIn: uint64(expiry.Unix() - sent.Unix()), Scope: issued}
		return nil
	})
	outcome := operationResult(event, err, response.AccessToken != "")
	if errors.Is(err, oidc.ErrInvalidScope()) || errors.Is(err, oidc.ErrInvalidTarget()) {
		outcome.Outcome, outcome.ReasonCode = "rejected", "invalidRequest"
	}
	s.events.Offer(outcome)
	return response, err
}
