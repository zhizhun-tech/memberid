package oidcprovider

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zhizhun-tech/memberid/internal/identity"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

type clientAssertion struct {
	Issuer    string       `json:"iss"`
	Subject   string       `json:"sub"`
	Audience  jwt.Audience `json:"aud"`
	Issued    int64        `json:"iat"`
	NotBefore int64        `json:"nbf"`
	Expires   int64        `json:"exp"`
	ID        string       `json:"jti"`
}

// Only the registered public key is trusted. The protected header may
// select a local generation but cannot supply a key or a network location.
func verifyClientAssertion(raw, client, issuer string, now time.Time, lookup func(string) (any, error)) (string, clientAssertion, error) {
	var c clientAssertion
	header, _, ok := strings.Cut(raw, ".")
	decoded, err := base64.RawURLEncoding.DecodeString(header)
	if !ok || err != nil || !json.Valid(decoded) || !exactObject(decoded, []string{"alg", "typ", "kid"}) {
		return "", c, identity.ErrInvalid
	}
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(token.Headers) != 1 {
		return "", c, identity.ErrInvalid
	}
	h := token.Headers[0]
	if typ := h.ExtraHeaders[jose.HeaderType]; typ != nil && typ != "client-authentication+jwt" && typ != "JWT" {
		return "", c, identity.ErrInvalid
	}
	if h.KeyID == "" || client == "" || issuer == "" {
		return "", c, identity.ErrInvalid
	}
	public, err := lookup(h.KeyID)
	if err != nil {
		return "", c, err
	}
	var payload json.RawMessage
	if token.Claims(public, &c, &payload) != nil || !exactObject(payload, []string{"iss", "sub", "aud", "iat", "exp", "nbf", "jti"}) ||
		c.Issuer != client || c.Subject != client || !slices.Equal(c.Audience, jwt.Audience{issuer}) ||
		c.Issued <= 0 || c.Issued > now.Unix() || c.NotBefore > now.Unix() || c.Expires <= now.Unix() || c.Expires-c.Issued > 120 ||
		len(c.ID) > 128 || strings.TrimSpace(c.ID) == "" {
		return "", c, identity.ErrInvalid
	}
	return h.KeyID, c, nil
}

func (s *Service) assertionToken(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm
	if len(r.Header.Values("Authorization")) != 0 || form.Has("client_secret") ||
		form.Get("client_assertion_type") != assertionType || form.Get("client_assertion") == "" ||
		r.URL.Path == "/oauth/token" && form.Get("grant_type") != "client_credentials" && form.Get("grant_type") != string(oidc.GrantTypeTokenExchange) {
		op.RequestError(w, r, oidc.ErrInvalidRequest(), nil)
		return
	}
	ctx := op.ContextWithIssuer(r.Context(), s.configuration.Issuer)
	id := form.Get("client_id")
	var kind string
	kid, claims, err := verifyClientAssertion(form.Get("client_assertion"), id, s.configuration.Issuer, s.now(), func(key string) (any, error) {
		der, registered, err := s.store.ServiceAssertionKey(ctx, id, key)
		if err != nil {
			return nil, err
		}
		kind = registered
		return x509.ParsePKIXPublicKey(der)
	})
	if err == nil {
		err = s.store.ConsumeAssertion(ctx, id, kid, claims.ID, time.Unix(claims.Expires, 0))
	}
	if err != nil {
		if errors.Is(err, identity.ErrInvalid) || errors.Is(err, identity.ErrIneligible) || errors.Is(err, identity.ErrNotFound) {
			op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
		} else {
			op.RequestError(w, r, oidc.ErrServerError(), nil)
		}
		return
	}
	client := authenticatedClient{id: id, keyID: kid}
	if r.URL.Path != "/oauth/token" || serviceSelection(form) || form.Get("grant_type") == string(oidc.GrantTypeTokenExchange) {
		s.serviceRequest(w, r, client)
		return
	}
	ctx = context.WithValue(ctx, authenticatedClientKey{}, &client)
	ctx = context.WithValue(ctx, resourceIndicatorsKey{}, form["resource"])
	ctx = context.WithValue(ctx, applicationOrganizationKey{}, form.Get("memberid_organization"))
	if kind != "oidcApplication" {
		op.RequestError(w, r, oidc.ErrUnauthorizedClient(), nil)
		return
	}
	registered, err := s.storage.client(ctx, id)
	if err != nil || !registered.registration.ClientCredentials {
		op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
		return
	}
	request, err := s.storage.ClientCredentialsTokenRequest(ctx, id, strings.Fields(form.Get("scope")))
	if err != nil {
		op.RequestError(w, r, err, nil)
		return
	}
	response, err := op.CreateClientCredentialsTokenResponse(ctx, request, s.protocol, registered)
	if err != nil {
		op.RequestError(w, r, err, nil)
		return
	}
	oidchttp.MarshalJSON(w, response)
}
