package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

type provider struct {
	http      *http.Client
	discovery *oidc.DiscoveryConfiguration
	oauth     oauth2.Config
	keys      oidc.KeySet
}

func (a *app) resource() string { return a.cfg.Origin + "/reports" }

func (a *app) authorize(state string, l login) string {
	age := "14400"
	if l.source != "" {
		age = "0"
	}
	return a.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(l.verifier),
		oauth2.SetAuthURLParam("nonce", l.nonce), oauth2.SetAuthURLParam("max_age", age),
		oauth2.SetAuthURLParam("resource", a.resource()))
}

func (a *app) exchange(ctx context.Context, l login, code string) (*session, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, a.http)
	t, err := a.oauth.Exchange(ctx, code, oauth2.VerifierOption(l.verifier), oauth2.SetAuthURLParam("resource", a.resource()))
	if err != nil {
		return nil, err
	}
	id, _ := t.Extra("id_token").(string)
	verifier := rp.NewIDTokenVerifier(a.cfg.Issuer, a.cfg.ClientID, a.keys,
		rp.WithSupportedSigningAlgorithms("RS256"), rp.WithNonce(func(context.Context) string { return l.nonce }))
	c, err := rp.VerifyTokens[*oidc.IDTokenClaims](ctx, t.AccessToken, id, verifier)
	// MemberID includes the selected resource alongside this client in the ID Token.
	if err != nil || c.AccessTokenHash == "" || c.AuthorizedParty != a.cfg.ClientID ||
		len(c.Audience) != 2 || !slices.Contains(c.Audience, a.resource()) || c.Claims["org_id"] != a.cfg.OrganizationID ||
		t.RefreshToken == "" || !strings.EqualFold(t.TokenType, "Bearer") {
		return nil, errDenied
	}
	auth := c.AuthTime.AsTime()
	now := a.now()
	if auth.After(now) || now.Sub(auth) > idle || l.source != "" && (auth.Unix() < l.start.Unix() || now.Sub(auth) >= recent) {
		return nil, errDenied
	}
	return &session{subject: c.Subject, csrf: random(), access: t.AccessToken, refresh: t.RefreshToken,
		authenticated: auth, absolute: auth.Add(24 * time.Hour), idle: now.Add(idle)}, nil
}

var (
	errNeedsActivity = errors.New("foreground activity required")
	errDenied        = errors.New("access ended")
	errUnavailable   = errors.New("verification unavailable")
)

// Never follow redirects, log the form or propagate issuer errors to the browser.
func (a *app) post(ctx context.Context, endpoint, id, secret string, form url.Values, result any) error {
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return errUnavailable
	}
	req.SetBasicAuth(id, secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := a.http.Do(req)
	if err != nil {
		return errUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errUnavailable
	}
	if result != nil {
		body, err := io.ReadAll(io.LimitReader(res.Body, 65537))
		if err != nil || len(body) > 65536 || json.Unmarshal(body, result) != nil {
			return errUnavailable
		}
	}
	return nil
}

// The caller holds the session lock until the replacement pair is stored.
// Even a lost response may have consumed the old token. Never retry it.
func (a *app) rotate(ctx context.Context, s *session) error {
	var pair struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Type    string `json:"token_type"`
	}
	err := a.post(ctx, a.discovery.TokenEndpoint, a.cfg.ClientID, a.cfg.ClientSecret, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {s.refresh}, "resource": {a.resource()},
	}, &pair)
	if err != nil || pair.Access == "" || pair.Refresh == "" || pair.Refresh == s.refresh || !strings.EqualFold(pair.Type, "Bearer") {
		return errDenied
	}
	s.access, s.refresh, s.tokenExpiry = pair.Access, pair.Refresh, time.Time{}
	return nil
}

func (a *app) revoke(refresh string) error {
	return a.post(context.Background(), a.discovery.RevocationEndpoint, a.cfg.ClientID, a.cfg.ClientSecret,
		url.Values{"token": {refresh}, "token_type_hint": {"refresh_token"}}, nil)
}

// The report API lives in this process. Only it uses the verifier secret.
// A missing decision is different from an explicit inactive response.
func (a *app) verify(ctx context.Context, s *session, sensitive bool) error {
	form := url.Values{"token": {s.access}}
	if sensitive {
		form.Set("memberid_auth_time", "true")
	}
	var v struct {
		Active         *bool    `json:"active"`
		Issuer         string   `json:"iss"`
		Subject        string   `json:"sub"`
		OrganizationID string   `json:"org_id"`
		ClientID       string   `json:"client_id"`
		Audience       []string `json:"aud"`
		Scope          string   `json:"scope"`
		Exp            int64    `json:"exp"`
		AuthTime       int64    `json:"auth_time"`
	}
	err := a.post(ctx, a.discovery.IntrospectionEndpoint, a.cfg.VerifierID, a.cfg.VerifierSecret, form, &v)
	if err != nil || v.Active == nil {
		return errUnavailable
	}
	if !*v.Active {
		return errDenied
	}
	if v.Issuer != a.cfg.Issuer || v.Subject != s.subject || v.OrganizationID != a.cfg.OrganizationID || v.ClientID != a.cfg.ClientID ||
		len(v.Audience) != 1 || v.Audience[0] != a.resource() || v.Scope != a.cfg.ResourceID+"/publish" ||
		v.Exp <= a.now().Unix() || sensitive && v.AuthTime != s.authenticated.Unix() {
		return errUnavailable
	}
	s.tokenExpiry = time.Unix(v.Exp, 0)
	return nil
}
