//go:build integration

package oidcprovider

import (
	"errors"
	"net/url"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (f *fixture) signClaims(claims map[string]any) string {
	f.t.Helper()
	return f.signClaimsWithType(claims, "JWT")
}

func (f *fixture) signClaimsWithType(claims map[string]any, typ jose.ContentType) string {
	f.t.Helper()
	config := f.service.configuration
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: config.SigningKey}, new(jose.SignerOptions).WithType(typ).WithHeader("kid", config.KeyID))
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func TestSubjectHintRequiresIssuingClient(t *testing.T) {
	f := newFixture(t)
	tokens := f.tokens()
	for _, clientID := range []string{secondClientID, registrationClientID} {
		r, _ := f.authorization(clientID, "openid", url.Values{"id_token_hint": {tokens["id_token"].(string)}})
		requireAuthorizationError(t, r, "invalid_request")
	}
	for _, key := range []string{"aud", "sub", "sid"} {
		claims := f.signedClaims(tokens["id_token"].(string))
		delete(claims, key)
		r, _ := f.authorization(exampleClientID, "openid", url.Values{"id_token_hint": {f.signClaims(claims)}})
		requireAuthorizationError(t, r, "invalid_request")
	}
	r, _ := f.authorization(exampleClientID, "openid", url.Values{"id_token_hint": {tokens["access_token"].(string)}})
	requireAuthorizationError(t, r, "invalid_request")
}

func TestSubjectLogoutRequiresExactGrant(t *testing.T) {
	f := newFixture(t)
	tokens := f.tokens()
	claims := f.signedClaims(tokens["id_token"].(string))
	claims["sub"] = f.otherMember.ID
	query := url.Values{"id_token_hint": {f.signClaims(claims)}}
	f.status(f.call(f.browser, "GET", "/oauth/logout?"+query.Encode(), nil, nil), 200)
	f.status(f.userinfo(tokens["access_token"].(string)), 200)
	query.Set("id_token_hint", tokens["id_token"].(string))
	f.status(f.call(f.browser, "GET", "/oauth/logout?"+query.Encode(), nil, nil), 302)
	f.status(f.userinfo(tokens["access_token"].(string)), 401)
}

func TestSubjectBoundToGrantRelations(t *testing.T) {
	f := newConfiguredFixture(t, true)
	tokens := f.refreshTokens()
	access, refresh := tokens["access_token"].(string), tokens["refresh_token"].(string)
	id := f.signedClaims(access)["jti"].(string)
	ctx := t.Context()
	// Both Members use this phone. Move the parent to the other organization
	// while retaining the original snapshots to simulate inconsistent state.
	if _, err := f.store.Database().Exec(ctx, `UPDATE oidc_grants SET data=(data-'bindingId')||jsonb_build_object('memberId',$1::text,'organizationId',$2::text)`, f.otherMember.ID, f.otherMember.OrganizationID); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(access), 401)
	r := f.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {access}}, map[string]string{"Authorization": basicCredential(exampleClientID, f.secret)})
	f.status(r, 200)
	if jsonObject(t, r)["active"] != false {
		t.Fatal("introspection accepted a mismatched grant")
	}
	f.invalidRefresh(exampleClientID, refresh)
	if err := f.service.storage.RevokeToken(ctx, id, f.member.ID, exampleClientID); err != nil {
		t.Fatal(err)
	}
	page, err := ListGrants(ctx, f.store, GrantFilter{SubjectKind: "member", Subject: f.otherMember.ID, Limit: 1})
	if err != nil || len(page.Items) != 1 || page.Items[0].RevokedAt != nil {
		t.Fatal("mismatched subject affected another grant", err)
	}
}

func TestSubjectCollisionDoesNotSelectUserInfo(t *testing.T) {
	f := newConfiguredFixture(t, true)
	access := f.refreshTokens()["access_token"].(string)
	id := f.signedClaims(access)["jti"].(string)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE oidc_refresh_tokens SET id=$1", id); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(access), 401)
}

func TestSubjectRegistrationCollision(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	memberAccess := f.tokens()["access_token"].(string)
	// The registry prevents a second subject at the Member's UUID.
	alias := f.member.ID
	_, err := f.store.Database().Exec(ctx, "INSERT INTO authentication_factors(id,type,subject) VALUES($1,'phone','+8619900000002')", identity.ParseKey[identity.Factor](alias))
	var collision *pgconn.PgError
	if !errors.As(err, &collision) || collision.Code != "23505" || collision.ConstraintName != "resource_ids_pkey" {
		t.Fatal("expected a cross-kind reservation conflict", err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000002")
	if err != nil {
		t.Fatal(err)
	}
	factorID := factor.ID
	f.browser = browserClient()
	page, verifier := f.loginPage(registrationClientID, "openid phone registration_identity")
	page = f.submit(page.body, "send", url.Values{"phone": {"19900000002"}})
	f.status(page, 200)
	page = f.submit(page.body, "verify", url.Values{"code": {f.sender.latest()}})
	f.status(page, 200)
	response := f.exchange(registrationClientID, f.complete(page, ""), verifier)
	f.status(response, 200)
	tokens := jsonObject(t, response)
	access, hint := tokens["access_token"].(string), tokens["id_token"].(string)
	if f.signedClaims(access)["sub"] != factorID || f.signedClaims(hint)["sub"] != factorID {
		t.Fatal("factor client received another subject")
	}
	for kind, subject := range map[string]string{"member": f.member.ID, "factor": factorID} {
		for _, filterKind := range []string{"", kind} {
			page, err := ListGrants(ctx, f.store, GrantFilter{SubjectKind: filterKind, Subject: subject, Limit: 10})
			if err != nil || len(page.Items) != 1 || page.Items[0].SubjectKind != kind || page.Items[0].Subject != subject {
				t.Fatal("filter crossed subject kinds", kind, err)
			}
		}
	}
	id := f.signedClaims(access)["jti"].(string)
	if err := f.service.storage.RevokeToken(ctx, id, f.member.ID, registrationClientID); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(access), 200)
	query := url.Values{"id_token_hint": {hint}}
	f.status(f.call(f.browser, "GET", "/oauth/logout?"+query.Encode(), nil, nil), 302)
	f.status(f.userinfo(access), 401)
	f.status(f.userinfo(memberAccess), 200)
}

func TestSubjectFilterRejectsMalformedClient(t *testing.T) {
	f := newFixture(t)
	if page, err := ListGrants(t.Context(), f.store, GrantFilter{ClientID: f.member.ID, Limit: 1}); err != nil || len(page.Items) != 0 {
		t.Fatal("Member resolved as a client", err)
	}
	if _, err := ListGrants(t.Context(), f.store, GrantFilter{ClientID: "app_" + f.member.ID, Limit: 1}); err != identity.ErrInvalid {
		t.Fatal("invalid client filter", err)
	}
}
