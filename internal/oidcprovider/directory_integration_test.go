//go:build integration

package oidcprovider

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func directoryLogin(t *testing.T, f *fixture) (string, string, string) {
	t.Helper()
	_, verifier, callback := beginDingTalk(t, f, exampleClientID, "openid offline_access", f.member.OrganizationID)
	response := f.call(f.browser, "GET", callback, nil, nil)
	f.status(response, 303)
	page := f.call(f.browser, "GET", response.header.Get("Location"), nil, nil)
	f.status(page, 200)
	memberID := admittedMember(t, f, f.member.OrganizationID)
	return f.complete(page, memberID), verifier, memberID
}

func TestDirectoryOutageRetryAndReplayRevocation(t *testing.T) {
	for _, kind := range []string{"code", "refresh"} {
		t.Run(kind, func(t *testing.T) {
			f := newConfiguredFixture(t, true)
			provider, _ := enableDingTalk(t, f, false)
			code, verifier, _ := directoryLogin(t, f)
			request := func() reply { return f.exchange(exampleClientID, code, verifier) }
			if kind == "refresh" {
				first := request()
				f.status(first, 200)
				secret := jsonObject(t, first)["refresh_token"].(string)
				request = func() reply { return f.refresh(exampleClientID, secret, "") }
			}
			provider.directoryError = errors.New("private directory diagnostic")
			// Fresh authoritative evidence tolerates an outage without losing replay protection.
			recovered := request()
			if strings.Contains(recovered.body, "private directory diagnostic") {
				t.Fatal("disclosed diagnostics")
			}
			f.status(recovered, 200)
			tokens := jsonObject(t, recovered)
			provider.directoryError = dingtalk.ErrUnavailable
			replayed := request()
			if kind == "refresh" {
				f.status(replayed, 200)
				provider.directoryError = nil
				f.status(f.refresh(exampleClientID, tokens["refresh_token"].(string), ""), 200)
				f.status(f.userinfo(tokens["access_token"].(string)), 200)
				return
			}
			f.status(replayed, 400)
			if jsonObject(t, replayed)["error"] != "invalid_grant" {
				t.Fatal("provider failure masked replay")
			}
			provider.directoryError = nil
			f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
			f.status(f.userinfo(tokens["access_token"].(string)), 401)
			var revoked bool
			if err := f.store.Database().QueryRow(t.Context(), "SELECT revoked_at IS NOT NULL FROM oidc_grants").Scan(&revoked); err != nil || !revoked {
				t.Fatal("replay did not persist family revocation", err)
			}
		})
	}
}

func TestLinkedPhoneDirectoryFallbackAndDefinitiveDenial(t *testing.T) {
	f := newConfiguredFixture(t, true)
	provider, apps := enableDingTalk(t, f, true)
	app, err := apps.Inspect(t.Context(), f.member.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(t.Context(), "dingtalk", app.ProviderID, "example-union")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	proof, err := f.service.dingtalk.Verify(t.Context(), app.LoginContext(), "synthetic-code")
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), f.store.Database(), func(tx pgx.Tx) error { _, err := f.service.dingtalk.Admit(t.Context(), tx, proof); return err }); err != nil {
		t.Fatal(err)
	}
	// Explicitly assign the linked directory before checking independent phone login.
	if _, err := f.store.Database().Exec(t.Context(), `UPDATE members m SET authority_kind='external',authority_binding_id=b.id FROM member_auth_factor_bindings b WHERE b.member_id=m.id AND b.provider_id=$1`, app.ProviderID); err != nil {
		t.Fatal(err)
	}
	// Disabling the interactive adapter must not bypass employment checks.
	f.service.dingtalk = nil
	provider.directoryError = dingtalk.ErrUnavailable
	tokens := f.refreshTokens()
	original := f.signedClaims(tokens["id_token"].(string))
	response := f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(response, 200)
	tokens = jsonObject(t, response)
	if f.signedClaims(tokens["id_token"].(string))["auth_time"] != original["auth_time"] || provider.directoryCalls.Load() != 2 {
		t.Fatal("directory refresh reset authentication or skipped verification")
	}
	provider.directoryError = dingtalk.ErrIdentityConflict
	f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
	provider.directoryError = dingtalk.ErrAuthorizationDenied
	response = f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(response, 200)
	tokens = jsonObject(t, response)
	current, err := apps.Inspect(t.Context(), app.OrganizationID)
	if err != nil || current.AuthorizationStatus != "revoked" {
		t.Fatal("definitive current authorization denial was not retained", err)
	}
	// A stored application denial prevents further directory calls for the phone grant.
	calls := provider.directoryCalls.Load()
	provider.directoryError = nil
	response = f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(response, 200)
	tokens = jsonObject(t, response)
	f.status(f.userinfo(tokens["access_token"].(string)), 200)
	if provider.directoryCalls.Load() != calls {
		t.Fatal("phone grant depended on the revoked application")
	}
}

func TestDirectoryChecksPreserveIndependentGrants(t *testing.T) {
	f := newConfiguredFixture(t, true)
	provider, apps := enableDingTalk(t, f, false)
	seedOIDCClient(t, f.store, config.Client{ID: attendanceClientID, SecretSHA256: config.SecretHash(f.secret),
		RedirectURIs: []string{callback}, SubjectKind: "member", OrganizationID: f.member.OrganizationID, Refresh: true}, false)
	code, verifier, member := directoryLogin(t, f)
	provider.directoryBefore = func() {
		if _, err := apps.SynchronizeAuthorization(t.Context(), f.member.OrganizationID); err != nil {
			t.Error(err)
		}
	}
	first := f.exchange(exampleClientID, code, verifier)
	f.status(first, 200)
	renewed := f.refresh(exampleClientID, jsonObject(t, first)["refresh_token"].(string), "")
	f.status(renewed, 200)
	provider.directoryBefore = nil
	page, proof := f.loginPage(attendanceClientID, "openid offline_access")
	second := f.exchange(attendanceClientID, f.complete(page, member), proof)
	f.status(second, 200)
	other := jsonObject(t, second)["refresh_token"].(string)

	// The second client finishes its own refresh during the first lookup.
	nested := make(chan reply, 1)
	provider.directoryBefore = func() {
		provider.directoryBefore = nil
		nested <- f.refresh(attendanceClientID, other, "")
	}
	outer := f.refresh(exampleClientID, jsonObject(t, renewed)["refresh_token"].(string), "")
	f.status(outer, 200)
	select {
	case inner := <-nested:
		f.status(inner, 200)
		for _, result := range []reply{inner, outer} {
			info := f.userinfo(jsonObject(t, result)["access_token"].(string))
			f.status(info, 200)
			if jsonObject(t, info)["sub"] != member {
				t.Fatal("refresh changed the Member")
			}
		}
	default:
		t.Fatal("refresh skipped the directory lookup")
	}
}

func TestDirectoryObservationRejectsConcurrentInvalidation(t *testing.T) {
	for _, kind := range []string{"organization lifecycle", "manual block cycle", "external departure cycle", "credential rotation", "reauthorization", "binding revocation"} {
		t.Run(kind, func(t *testing.T) {
			f := newConfiguredFixture(t, true)
			provider, apps := enableDingTalk(t, f, false)
			code, verifier, memberID := directoryLogin(t, f)
			first := f.exchange(exampleClientID, code, verifier)
			f.status(first, 200)
			secret := jsonObject(t, first)["refresh_token"].(string)
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			provider.directoryBefore = func() { close(started); <-release }
			result := make(chan reply, 1)
			go func() { result <- f.refresh(exampleClientID, secret, "") }()
			select {
			case <-started:
			case <-time.After(10 * time.Second):
				t.Fatal("directory request did not start")
			}
			switch kind {
			case "organization lifecycle":
				for _, status := range []string{"disabled", "enabled"} {
					if _, err := f.store.UpdateOrganization(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, identity.OrganizationChange{Status: &status}); err != nil {
						t.Fatal(err)
					}
				}
			case "manual block cycle":
				for _, blocked := range []bool{true, false} {
					if _, err := f.store.UpdateMember(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, memberID, identity.MemberChange{ManualBlocked: &blocked}); err != nil {
						t.Fatal(err)
					}
				}
			case "external departure cycle":
				for _, departed := range []bool{true, false} {
					if _, err := f.store.SetExternalDeparture(t.Context(), f.member.OrganizationID, memberID, departed); err != nil {
						t.Fatal(err)
					}
				}
			case "credential rotation":
				if _, err := apps.Configure(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, identity.DingTalkApplicationInput{CorpID: "example-corp", ClientID: "example-client", ClientSecret: config.RandomSecret(), ExpectedRevision: 1}); err != nil {
					t.Fatal(err)
				}
			case "reauthorization":
				provider.authorizationError = dingtalk.ErrAuthorizationDenied
				if _, err := apps.SynchronizeAuthorization(t.Context(), f.member.OrganizationID); err != nil {
					t.Fatal(err)
				}
				provider.authorizationError = nil
				if _, err := apps.SynchronizeAuthorization(t.Context(), f.member.OrganizationID); err != nil {
					t.Fatal(err)
				}
			case "binding revocation":
				if _, err := f.store.Database().Exec(t.Context(), "UPDATE members SET authority_binding_id=NULL,authority_kind='local', eligibility_revision=eligibility_revision+1 WHERE id=$1", memberID); err != nil {
					t.Fatal(err)
				}
				bindings, err := f.store.Bindings(t.Context(), f.member.OrganizationID, memberID)
				if err != nil || len(bindings) != 1 {
					t.Fatal(err)
				}
				if err := f.store.RevokeBinding(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, memberID, bindings[0].FactorID); err != nil {
					t.Fatal(err)
				}
			}
			once.Do(func() { close(release) })
			response := <-result
			f.status(response, 400)
			if jsonObject(t, response)["error"] != "invalid_grant" {
				t.Fatal("stale observation issued tokens")
			}
			var unchanged bool
			if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*)=1 AND bool_and(secret_hash=$1) FROM oidc_refresh_tokens", config.SecretHash(secret)).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("rejected observation changed credentials", err)
			}
		})
	}
}
