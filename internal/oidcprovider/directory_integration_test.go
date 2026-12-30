//go:build integration

package oidcprovider

import (
	"errors"
	"strings"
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

func TestDirectoryLocalIssuanceAndReplayRevocation(t *testing.T) {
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
			t.Cleanup(func() {
				if provider.directoryCalls.Load() != 0 {
					t.Error("issuance contacted DingTalk")
				}
			})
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

func TestLinkedPhoneUsesStoredEmployment(t *testing.T) {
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
	if f.signedClaims(tokens["id_token"].(string))["auth_time"] != original["auth_time"] || provider.directoryCalls.Load() != 0 {
		t.Fatal("refresh changed authentication time or queried DingTalk")
	}
	provider.authorizationError = dingtalk.ErrAuthorizationDenied
	if _, err := apps.SynchronizeAuthorization(t.Context(), app.OrganizationID); err != nil {
		t.Fatal(err)
	}
	response = f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(response, 200)
	tokens = jsonObject(t, response)
	current, err := apps.Inspect(t.Context(), app.OrganizationID)
	if err != nil || current.AuthorizationStatus != "revoked" {
		t.Fatal("definitive current authorization denial was not retained", err)
	}
	// A known application denial affects that method. The independent phone
	// grant still requires current employment on the assigned authority.
	calls := provider.directoryCalls.Load()
	provider.authorizationError = nil
	response = f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(response, 200)
	tokens = jsonObject(t, response)
	f.status(f.userinfo(tokens["access_token"].(string)), 200)
	if calls != 0 || provider.directoryCalls.Load() != 0 {
		t.Fatal("unexpected upstream lookup")
	}
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE member_auth_factor_bindings SET employment_confirmed_at=now()-interval '72 hours' WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
	f.status(f.userinfo(tokens["access_token"].(string)), 401)
}

func TestDirectoryChecksPreserveIndependentGrants(t *testing.T) {
	f := newConfiguredFixture(t, true)
	provider, apps := enableDingTalk(t, f, false)
	seedOIDCClient(t, f.store, config.Client{ID: attendanceClientID, SecretSHA256: config.SecretHash(f.secret),
		RedirectURIs: []string{callback}, SubjectKind: "member", OrganizationID: f.member.OrganizationID, Refresh: true}, false)
	code, verifier, member := directoryLogin(t, f)
	if _, err := apps.SynchronizeAuthorization(t.Context(), f.member.OrganizationID); err != nil {
		t.Fatal(err)
	}
	first := f.exchange(exampleClientID, code, verifier)
	f.status(first, 200)
	renewed := f.refresh(exampleClientID, jsonObject(t, first)["refresh_token"].(string), "")
	f.status(renewed, 200)
	page, proof := f.loginPage(attendanceClientID, "openid offline_access")
	second := f.exchange(attendanceClientID, f.complete(page, member), proof)
	f.status(second, 200)
	other := jsonObject(t, second)["refresh_token"].(string)

	// A stalled refresh on one grant must leave the same session available
	// for renewal on another grant, even during a provider outage.
	provider.directoryError = dingtalk.ErrUnavailable
	gate, err := f.store.Database().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback(t.Context())
	if _, err := gate.Exec(t.Context(), "SELECT id FROM oidc_grants WHERE client_id=$1 FOR UPDATE", attendanceClientID); err != nil {
		t.Fatal(err)
	}
	nested := make(chan reply, 1)
	go func() { nested <- f.refresh(attendanceClientID, other, "") }()
	waitForBlockedTransaction(t, gate, gate.Conn().PgConn().PID())
	secret := jsonObject(t, renewed)["refresh_token"].(string)
	outer := make(chan reply, 1)
	go func() { outer <- f.refresh(exampleClientID, secret, "") }()
	var independent reply
	select {
	case independent = <-outer:
	case <-time.After(10 * time.Second):
		t.Fatal("a stalled grant blocked independent renewal")
	}
	if err := gate.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, result := range []reply{independent, <-nested} {
		f.status(result, 200)
		info := f.userinfo(jsonObject(t, result)["access_token"].(string))
		f.status(info, 200)
		if jsonObject(t, info)["sub"] != member {
			t.Fatal("refresh changed the Member")
		}
	}
	if provider.directoryCalls.Load() != 0 {
		t.Fatal("unexpected upstream lookup")
	}
}

// Pause issuance before it takes any locks needed by departure processing.
func duringIssuance(t *testing.T, f *fixture, protocol string, issue func() reply, change func()) reply {
	t.Helper()
	tx, err := f.store.Database().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	query := "SELECT client_id FROM oidc_clients FOR UPDATE"
	if protocol == "saml" {
		query = "SELECT id FROM saml_service_providers FOR UPDATE"
	}
	if _, err := tx.Exec(t.Context(), query); err != nil {
		t.Fatal(err)
	}
	done := make(chan reply, 1)
	go func() { done <- issue() }()
	waitForBlockedTransaction(t, tx, tx.Conn().PgConn().PID())
	change()
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	return <-done
}

func waitForBlockedTransaction(t *testing.T, tx pgx.Tx, blocker uint32) uint32 {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting uint32
		if err := tx.QueryRow(t.Context(), "SELECT COALESCE(min(pid),0) FROM pg_locks WHERE NOT granted AND $1::int=ANY(pg_blocking_pids(pid))", blocker).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting != 0 {
			return waiting
		}
		if time.Now().After(deadline) {
			t.Fatalf("no transaction blocked by backend %d", blocker)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDirectoryDepartureAfterIssuance(t *testing.T) {
	for _, kind := range []string{"code", "refresh"} {
		t.Run(kind, func(t *testing.T) {
			f := newConfiguredFixture(t, true)
			provider, _ := enableDingTalk(t, f, false)
			code, verifier, member := directoryLogin(t, f)
			issue := func() reply { return f.exchange(exampleClientID, code, verifier) }
			query := "SELECT id FROM authentication_requests WHERE code_hash IS NOT NULL FOR UPDATE"
			if kind == "refresh" {
				first := issue()
				f.status(first, 200)
				secret := jsonObject(t, first)["refresh_token"].(string)
				issue = func() reply { return f.refresh(exampleClientID, secret, "") }
				query = "SELECT id FROM oidc_grants FOR UPDATE"
			}
			provider.directoryError = dingtalk.ErrNotMember
			ctx := t.Context()
			gate, err := f.store.Database().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Rollback(ctx)
			if _, err := gate.Exec(ctx, query); err != nil {
				t.Fatal(err)
			}
			// Pause issuance after it has reached the session. Observe the
			// actual wait chain before allowing both transactions to finish.
			issued := make(chan reply, 1)
			go func() { issued <- issue() }()
			issuer := waitForBlockedTransaction(t, gate, gate.Conn().PgConn().PID())
			departed := make(chan error, 1)
			go func() {
				_, err := f.directory.Reconcile(ctx, f.member.OrganizationID)
				departed <- err
			}()
			waitForBlockedTransaction(t, gate, issuer)
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			response, err := <-issued, <-departed
			if err != nil {
				t.Fatal(err)
			}
			f.status(response, 200)
			var blocked bool
			if err := f.store.Database().QueryRow(ctx, "SELECT external_departure FROM members WHERE id=$1", member).Scan(&blocked); err != nil || !blocked {
				t.Fatal("departure did not commit", err)
			}
			tokens := jsonObject(t, response)
			f.status(f.userinfo(tokens["access_token"].(string)), 401)
			f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
		})
	}
}

func TestDirectoryLocalEligibilityDuringRefresh(t *testing.T) {
	for _, kind := range []string{"organization", "manual block", "departure", "credential rotation", "same authorization", "authorization denied", "binding revocation"} {
		t.Run(kind, func(t *testing.T) {
			f := newConfiguredFixture(t, true)
			provider, apps := enableDingTalk(t, f, false)
			org := f.member.OrganizationID
			code, verifier, member := directoryLogin(t, f)
			first := f.exchange(exampleClientID, code, verifier)
			f.status(first, 200)
			secret := jsonObject(t, first)["refresh_token"].(string)
			ctx := t.Context()
			response := duringIssuance(t, f, "oidc", func() reply { return f.refresh(exampleClientID, secret, "") }, func() {
				var err error
				switch kind {
				case "organization":
					status := "disabled"
					_, err = f.store.UpdateOrganization(ctx, identity.OperatorPrincipal(), org, identity.OrganizationChange{Status: &status})
				case "manual block":
					blocked := true
					_, err = f.store.UpdateMember(ctx, identity.OperatorPrincipal(), org, member, identity.MemberChange{ManualBlocked: &blocked})
				case "departure":
					provider.directoryError = dingtalk.ErrNotMember
					_, err = f.directory.Reconcile(ctx, org)
				case "credential rotation":
					_, err = apps.Configure(ctx, identity.OperatorPrincipal(), org, identity.DingTalkApplicationInput{CorpID: "example-corp", ClientID: "example-client", ClientSecret: config.RandomSecret(), ExpectedRevision: 1})
				case "same authorization", "authorization denied":
					if kind == "authorization denied" {
						provider.authorizationError = dingtalk.ErrAuthorizationDenied
					}
					_, err = apps.SynchronizeAuthorization(ctx, org)
				case "binding revocation":
					if _, err = f.store.Database().Exec(ctx, "UPDATE members SET authority_binding_id=NULL,authority_kind='local',eligibility_revision=eligibility_revision+1 WHERE id=$1", member); err != nil {
						t.Fatal(err)
					}
					bindings, readErr := f.store.Bindings(ctx, org, member)
					if readErr != nil || len(bindings) != 1 {
						t.Fatal(readErr)
					}
					err = f.store.RevokeBinding(ctx, identity.OperatorPrincipal(), org, member, bindings[0].FactorID)
				}
				if err != nil {
					t.Fatal(err)
				}
			})
			want := int64(0)
			if kind == "departure" {
				want = 1
			}
			if provider.directoryCalls.Load() != want {
				t.Fatal("unexpected directory call")
			}
			if kind == "credential rotation" || kind == "same authorization" {
				f.status(response, 200)
				return
			}
			f.status(response, 400)
			if jsonObject(t, response)["error"] != "invalid_grant" {
				t.Fatal("invalid eligibility outcome")
			}
			var rotated bool
			if err := f.store.Database().QueryRow(ctx, "SELECT EXISTS(SELECT FROM oidc_refresh_tokens WHERE secret_hash<>$1)", config.SecretHash(secret)).Scan(&rotated); err != nil || rotated {
				t.Fatal("rejected refresh issued another credential", err)
			}
		})
	}
}

func TestDirectoryMissedDepartureAtIssuance(t *testing.T) {
	f := newConfiguredFixture(t, true)
	provider, _ := enableDingTalk(t, f, false)
	org := f.member.OrganizationID
	code, verifier, member := directoryLogin(t, f)
	read := func() time.Time {
		var at time.Time
		if err := f.store.Database().QueryRow(t.Context(), "SELECT employment_confirmed_at FROM member_auth_factor_bindings WHERE member_id=$1 AND factor_type='dingtalk'", member).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	at := read()
	provider.directoryError = dingtalk.ErrNotMember
	first := f.exchange(exampleClientID, code, verifier)
	f.status(first, 200)
	renewal := f.refresh(exampleClientID, jsonObject(t, first)["refresh_token"].(string), "")
	f.status(renewal, 200)
	tokens := jsonObject(t, renewal)
	page, v := f.loginPage(exampleClientID, "openid offline_access")
	pending := f.complete(page, member)
	if !at.Equal(read()) || provider.directoryCalls.Load() != 0 {
		t.Fatal("SSO or issuance renewed evidence")
	}
	response := duringIssuance(t, f, "oidc", func() reply { return f.exchange(exampleClientID, pending, v) }, func() {
		if result, err := f.directory.Reconcile(t.Context(), org); err != nil || result.Departed != 1 {
			t.Fatal(result, err)
		}
	})
	f.status(response, 400)
	f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
	f.status(f.userinfo(tokens["access_token"].(string)), 401)
	if provider.directoryCalls.Load() != 1 {
		t.Fatal("issuance contacted the directory")
	}
}

func TestDingTalkReleasedIdentity(t *testing.T) {
	f := newConfiguredFixture(t, true)
	enableDingTalk(t, f, false)
	login := func() (string, string) {
		t.Helper()
		f.browser = browserClient()
		code, verifier, member := directoryLogin(t, f)
		token := f.exchange(exampleClientID, code, verifier)
		f.status(token, 200)
		tokens := jsonObject(t, token)
		if f.signedClaims(tokens["id_token"].(string))["sub"] != member {
			t.Fatal("wrong DingTalk subject")
		}
		return member, tokens["refresh_token"].(string)
	}
	original, refresh := login()
	ctx, org := t.Context(), f.member.OrganizationID
	bindings, err := f.store.Bindings(ctx, org, original)
	if err != nil || len(bindings) != 1 {
		t.Fatal(bindings, err)
	}
	if _, err = f.store.Database().Exec(ctx, "UPDATE members SET authority_kind='local',authority_binding_id=NULL,eligibility_revision=eligibility_revision+1 WHERE id=$1", original); err != nil {
		t.Fatal(err)
	}
	if err = f.store.RevokeBinding(ctx, identity.OperatorPrincipal(), org, original, bindings[0].FactorID); err != nil {
		t.Fatal(err)
	}
	if next, _ := login(); next == original {
		t.Fatal("released identity recovered the original Member")
	}
	f.status(f.refresh(exampleClientID, refresh, ""), 400)
}
