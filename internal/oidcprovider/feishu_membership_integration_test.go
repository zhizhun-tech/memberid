//go:build integration

package oidcprovider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func providerKey(t *testing.T, f *fixture) []byte {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(f.service.configuration.Secrets.ProviderKey)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// These are real HTTP/database flows with synthetic Feishu directory responses.
func admittedFeishuFixture(t *testing.T) (*fixture, *testFeishu, string) {
	t.Helper()
	f, provider, id, page := feishuAccountFixture(t)
	result := f.call(f.browser, "GET", startFeishuAccount(f, page, id), nil, nil)
	f.status(result, 200)
	if !strings.Contains(result.body, "Feishu is linked") {
		t.Fatal("could not admit synthetic Feishu identity")
	}
	if _, err := f.store.Database().Exec(t.Context(), `UPDATE members m SET authority_kind='external',authority_binding_id=b.id FROM member_auth_factor_bindings b WHERE b.member_id=m.id AND b.provider_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Database().Exec(t.Context(), `UPDATE feishu_applications SET auto_reactivate_members=true WHERE provider_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	provider.membershipCalls.Store(0)
	return f, provider, id
}

func feishuLoginCallback(t *testing.T, f *fixture, id string) (string, string) {
	t.Helper()
	f.browser = browserClient()
	page, verifier := f.loginPage(exampleClientID, "openid offline_access")
	response := f.submit(page.body, "feishu", url.Values{"organization": {f.member.OrganizationID}, "provider": {id}})
	location, err := url.Parse(f.externalDestination(response, "feishu"))
	if err != nil {
		t.Fatal(err)
	}
	return feishuCallbackPath + "?" + url.Values{"state": {location.Query().Get("state")}, "code": {"synthetic-code"}}.Encode(), verifier
}

func assertFeishuDeparture(t *testing.T, f *fixture, want bool) {
	t.Helper()
	member, err := f.store.Member(t.Context(), identity.ParseKey[identity.Organization](f.member.OrganizationID), identity.ParseKey[identity.Member](f.member.ID))
	if err != nil {
		t.Fatal(err)
	}
	departed := false
	for _, source := range member.BlockSources {
		departed = departed || source == "externalDeparture"
	}
	if departed != want {
		t.Fatal("incorrect stored departure", member)
	}
}

func verifyFeishuReturn(t *testing.T, f *fixture, apps *identity.FeishuApplications, providerID string) error {
	t.Helper()
	_, login, err := apps.LoginSource(t.Context(), f.member.OrganizationID, providerID)
	if err != nil {
		return err
	}
	_, err = apps.Verify(t.Context(), login, f.server.URL+feishuCallbackPath, "synthetic-code", config.RandomSecret())
	return err
}

func TestFeishuDepartureBlocksSharedOIDCAndSAML(t *testing.T) {
	f, provider, id := admittedFeishuFixture(t)
	sp := enableSAML(t, f)
	login, verifier := f.loginPage(exampleClientID, "openid offline_access")
	response := f.exchange(exampleClientID, f.complete(login, f.member.ID), verifier)
	f.status(response, 200)
	tokens := jsonObject(t, response)
	login, codeVerifier := f.loginPage(exampleClientID, "openid offline_access")
	code := f.complete(login, f.member.ID)
	samlLogin := samlPage(t, f, sp)
	provider.membershipDeparted.Store(true)
	result, err := f.service.feishu.ReconcileMemberships(t.Context())
	if err != nil || result.Checked != 1 || result.Departed != 1 {
		t.Fatal(result, err)
	}
	assertFeishuDeparture(t, f, true)
	f.status(f.userinfo(tokens["access_token"].(string)), 401)
	f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
	basic := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(exampleClientID+":"+f.secret))}
	f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {tokens["refresh_token"].(string)}}, basic), 200)
	f.status(f.exchange(exampleClientID, code, codeVerifier), 400)
	assertion := f.submit(samlLogin.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	if strings.Contains(assertion.body, "SAMLResponse") {
		t.Fatal("departed Member received a SAML assertion")
	}
	reused, _ := f.loginPage(exampleClientID, "openid")
	if strings.Contains(reused.body, `value="`+f.member.ID+`"`) {
		t.Fatal("SSO reused departed Member")
	}
	// A new process observes the same durable evidence; a provider outage cannot clear it.
	restarted, err := identity.NewFeishuApplications(f.store, providerKey(t, f), provider)
	if err != nil {
		t.Fatal(err)
	}
	provider.membershipError = feishu.ErrUnavailable
	if result, err := restarted.ReconcileMemberships(t.Context()); err != nil || result.Checked != 0 {
		t.Fatal("restart polled a departed binding", result, err)
	}
	if err := verifyFeishuReturn(t, f, restarted, id); !errors.Is(err, identity.ErrProviderUnavailable) {
		t.Fatal(err)
	}
	assertFeishuDeparture(t, f, true)
	provider.membershipError = nil
	provider.membershipDeparted.Store(false)
	if err := verifyFeishuReturn(t, f, restarted, id); err != nil {
		t.Fatal(err)
	}
	assertFeishuDeparture(t, f, false)
	// Recovery does not revive a grant rejected/revoked while departed.
	f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
	var members int
	if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*) FROM members WHERE organization_id=resource_uuid($1,'org')", f.member.OrganizationID).Scan(&members); err != nil || members != 1 {
		t.Fatal("reconciliation provisioned duplicate identities", members, err)
	}
}

func TestFeishuMembershipUnknownAndSourceFailuresAreDistinct(t *testing.T) {
	for _, kind := range []string{"unknown user", "permissions", "outage", "application revoked"} {
		t.Run(kind, func(t *testing.T) {
			f, provider, _ := admittedFeishuFixture(t)
			switch kind {
			case "unknown user":
				provider.membershipError = feishu.ErrMembershipUnknown
			case "permissions":
				provider.membershipError = feishu.ErrPermissionDenied
			case "outage":
				provider.membershipError = feishu.ErrUnavailable
			case "application revoked":
				provider.revoked.Store(true)
			}
			result, err := f.service.feishu.ReconcileMemberships(t.Context())
			if !errors.Is(err, identity.ErrFeishuReconciliationIncomplete) {
				t.Fatal(result, err)
			}
			if kind == "permissions" && result.PermissionDenied != 1 || kind == "unknown user" && result.Unknown != 1 {
				t.Fatal("unsafe operational classification", result)
			}
			assertFeishuDeparture(t, f, false)
			// Independent phone authentication retains its own eligibility.
			page, verifier := f.loginPage(exampleClientID, "openid")
			f.status(f.exchange(exampleClientID, f.complete(page, f.member.ID), verifier), 200)
			if kind == "application revoked" {
				providers, err := f.store.Providers(t.Context(), f.member.OrganizationID)
				if err != nil || providers[0].AuthorizationStatus != "revoked" {
					t.Fatal("application denial not recorded separately", err)
				}
			}
		})
	}
}

func TestFeishuMembershipChecksPreserveLogin(t *testing.T) {
	for _, when := range []string{"no recheck", "application", "before lookup", "during lookup"} {
		t.Run(when, func(t *testing.T) {
			f, provider, id := admittedFeishuFixture(t)
			ctx := t.Context()
			binding := func() (string, int64) {
				t.Helper()
				var key string
				var revision int64
				if err := f.store.Database().QueryRow(ctx, "SELECT id::text,employment_revision FROM member_auth_factor_bindings WHERE provider_id=$1 AND status='active'", id).Scan(&key, &revision); err != nil {
					t.Fatal(err)
				}
				return key, revision
			}
			original, revision := binding()
			callback, verifier := feishuLoginCallback(t, f, id)
			recheck := func() {
				provider.membershipBefore = nil
				if counts, err := f.service.feishu.ReconcileMemberships(ctx); err != nil || counts.Present != 1 {
					t.Error("expected one present employee", counts, err)
				}
			}
			switch when {
			case "application":
				if err := f.service.feishu.CheckApplications(ctx); err != nil {
					t.Fatal(err)
				}
			case "before lookup":
				recheck()
			case "during lookup":
				provider.membershipBefore = recheck
			}
			response := f.call(f.browser, "GET", callback, nil, nil)
			if response.status != 303 {
				t.Fatal("unchanged employment interrupted login", response.status)
			}
			page := f.call(f.browser, "GET", response.header.Get("Location"), nil, nil)
			token := f.exchange(exampleClientID, f.complete(page, f.member.ID), verifier)
			f.status(token, 200)
			if f.signedClaims(jsonObject(t, token)["id_token"].(string))["sub"] != f.member.ID {
				t.Fatal("unexpected Member")
			}
			current, latest := binding()
			if current != original || when == "during lookup" && (provider.membershipCalls.Load() != 2 || latest != revision+1) {
				t.Fatal("binding changed or late result overwrote newer evidence")
			}
			calls := provider.calls.Load()
			if replay := f.call(f.browser, "GET", callback, nil, nil); replay.status == 303 || provider.calls.Load() != calls {
				t.Fatal("consumed callback was reused")
			}
		})
	}
}

func TestFeishuRecheckBeforeAdmission(t *testing.T) {
	f, _, id := admittedFeishuFixture(t)
	ctx := t.Context()
	apps := f.service.feishu
	_, login, err := apps.LoginSource(ctx, f.member.OrganizationID, id)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := apps.Verify(ctx, login, f.server.URL+feishuCallbackPath, "synthetic-code", config.RandomSecret())
	if err != nil {
		t.Fatal(err)
	}
	if counts, err := apps.ReconcileMemberships(ctx); err != nil || counts.Present != 1 {
		t.Fatal(counts, err)
	}
	var admission identity.MemberAdmission
	err = pgx.BeginFunc(ctx, f.store.Database(), func(tx pgx.Tx) error {
		var err error
		admission, err = apps.Admit(ctx, tx, proof)
		return err
	})
	if err != nil || admission.MemberID != f.member.ID {
		t.Fatal("unchanged employment interrupted admission", err)
	}
}

func TestFeishuMembershipCallbackFailures(t *testing.T) {
	for _, test := range []struct{ change, diagnosis string }{
		{"departure and rehire", "attempt/stateChanged"},
		{"organization disabled", "attempt/stateChanged"},
		{"outage", "provider/providerUnavailable"},
	} {
		t.Run(test.change, func(t *testing.T) {
			f, provider, id := admittedFeishuFixture(t)
			callback, _ := feishuLoginCallback(t, f, id)
			switch test.change {
			case "outage":
				provider.membershipError = feishu.ErrUnavailable
			case "organization disabled":
				provider.membershipBefore = func() {
					if _, err := f.store.Database().Exec(t.Context(), "UPDATE organizations SET status='disabled',lifecycle_revision=lifecycle_revision+1 WHERE id=$1", f.member.OrganizationID); err != nil {
						t.Error(err)
					}
				}
			case "departure and rehire":
				provider.membershipBefore = func() {
					provider.membershipBefore = nil
					provider.membershipDeparted.Store(true)
					if _, err := f.service.feishu.ReconcileMemberships(t.Context()); err != nil {
						t.Error(err)
					}
					provider.membershipDeparted.Store(false)
					if err := verifyFeishuReturn(t, f, f.service.feishu, id); err != nil {
						t.Error(err)
					}
				}
			}
			recorder := enableAuthenticationEvents(t, f)
			response := f.call(f.browser, "GET", callback, nil, nil)
			recorder.Close(time.Second)
			events := authenticationEvents(t, f)
			if response.status != 200 || response.header.Get("Set-Cookie") != "" || len(events) != 1 {
				t.Fatal("expected one failed callback without a session")
			}
			if got := events[0].CallbackStage + "/" + events[0].CallbackReason; got != test.diagnosis {
				t.Fatal("unexpected membership diagnosis", got)
			}
			if test.change == "departure and rehire" {
				assertFeishuDeparture(t, f, false)
			}
		})
	}
}

func TestFeishuMembershipStaleObservationsCannotOverridePolicy(t *testing.T) {
	for _, kind := range []string{"member", "organization", "provider", "authorization", "binding", "factor", "other observation"} {
		t.Run(kind, func(t *testing.T) {
			f, provider, id := admittedFeishuFixture(t)
			provider.membershipDeparted.Store(true)
			provider.membershipBefore = func() {
				query := ""
				args := []any{id}
				switch kind {
				case "member":
					query = "UPDATE members SET manual_block=true,eligibility_revision=eligibility_revision+1 WHERE organization_id=(SELECT organization_id FROM feishu_applications WHERE provider_id=$1)"
				case "organization":
					query = "UPDATE organizations SET status='disabled',lifecycle_revision=lifecycle_revision+1 WHERE id=(SELECT organization_id FROM feishu_applications WHERE provider_id=$1)"
				case "provider":
					query = "UPDATE feishu_applications SET revision=revision+1 WHERE provider_id=$1"
				case "authorization":
					query = "UPDATE feishu_applications SET authorization_revision=authorization_revision+1 WHERE provider_id=$1"
				case "binding":
					query = "UPDATE member_auth_factor_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE provider_id=$1"
				case "factor":
					query = "UPDATE authentication_factors SET status='disabled' WHERE provider_id=$1"
				case "other observation":
					provider.membershipBefore = nil
					provider.membershipDeparted.Store(false)
					if _, err := f.service.feishu.ReconcileMemberships(t.Context()); err != nil {
						t.Fatal(err)
					}
					provider.membershipDeparted.Store(true)
					return
				}
				if _, err := f.store.Database().Exec(t.Context(), query, args...); err != nil {
					t.Fatal(err)
				}
			}
			result, err := f.service.feishu.ReconcileMemberships(t.Context())
			if !errors.Is(err, identity.ErrFeishuReconciliationIncomplete) || result.Conflicts != 1 {
				t.Fatal("stale observation committed", result, err)
			}
			assertFeishuDeparture(t, f, false)
		})
	}
}

func TestFeishuReturningEmployeePreservesLocalRevocations(t *testing.T) {
	for _, kind := range []string{"manual block", "binding revoked", "DingTalk departure"} {
		t.Run(kind, func(t *testing.T) {
			f, provider, id := admittedFeishuFixture(t)
			provider.membershipDeparted.Store(true)
			if _, err := f.service.feishu.ReconcileMemberships(t.Context()); err != nil {
				t.Fatal(err)
			}
			query := ""
			switch kind {
			case "manual block":
				query = "UPDATE members SET manual_block=true,eligibility_revision=eligibility_revision+1"
			case "binding revoked":
				query = "UPDATE member_auth_factor_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE factor_type='feishu'"
			case "DingTalk departure":
				query = "UPDATE members SET authority_kind='local',authority_binding_id=NULL,external_departure=true,eligibility_revision=eligibility_revision+1"
			}
			if _, err := f.store.Database().Exec(t.Context(), query); err != nil {
				t.Fatal(err)
			}
			provider.membershipDeparted.Store(false)
			err := verifyFeishuReturn(t, f, f.service.feishu, id)
			if kind == "binding revoked" {
				if !errors.Is(err, identity.ErrStaleVerification) {
					t.Fatal("expected verification to reject the revoked binding", err)
				}
				var status string
				if err := f.store.Database().QueryRow(t.Context(), "SELECT status FROM member_auth_factor_bindings WHERE factor_type='feishu'").Scan(&status); err != nil || status != "revoked" {
					t.Fatal("binding revived", err)
				}
			} else if err != nil {
				t.Fatal(err)
			} else {
				member, err := f.store.Member(t.Context(), identity.ParseKey[identity.Organization](f.member.OrganizationID), identity.ParseKey[identity.Member](f.member.ID))
				if err != nil || member.Status != "blocked" {
					t.Fatal("local block cleared", member, err)
				}
			}
		})
	}
}

func TestFeishuSecondaryDepartureInvalidatesEarlierProof(t *testing.T) {
	ctx := t.Context()
	f, provider, id, page := feishuAccountFixture(t)
	result := f.call(f.browser, "GET", startFeishuAccount(f, page, id), nil, nil)
	f.status(result, 200)
	apps := f.service.feishu
	_, login, err := apps.LoginSource(ctx, f.member.OrganizationID, id)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := apps.Verify(ctx, login, f.server.URL+feishuCallbackPath, "synthetic-code", config.RandomSecret())
	if err != nil {
		t.Fatal(err)
	}
	provider.membershipDeparted.Store(true)
	if _, err := apps.ReconcileMemberships(ctx); err != nil {
		t.Fatal(err)
	}
	assertFeishuDeparture(t, f, false)
	provider.membershipDeparted.Store(false)
	if err := verifyFeishuReturn(t, f, apps, id); err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, f.store.Database(), func(tx pgx.Tx) error {
		_, err := apps.Admit(ctx, tx, proof)
		return err
	})
	if err == nil {
		t.Fatal("secondary return revived a proof from before departure")
	}
}

func TestFeishuDepartureBeforeLoginAndFinalAdmission(t *testing.T) {
	for _, when := range []string{"before login", "during directory I/O", "before admission"} {
		t.Run(when, func(t *testing.T) {
			f, provider, id := admittedFeishuFixture(t)
			if when == "before admission" {
				_, login, err := f.service.feishu.LoginSource(t.Context(), f.member.OrganizationID, id)
				if err != nil {
					t.Fatal(err)
				}
				proof, err := f.service.feishu.Verify(t.Context(), login, f.server.URL+feishuCallbackPath, "synthetic-code", config.RandomSecret())
				if err != nil {
					t.Fatal(err)
				}
				provider.membershipDeparted.Store(true)
				if _, err := f.service.feishu.ReconcileMemberships(t.Context()); err != nil {
					t.Fatal(err)
				}
				err = pgx.BeginFunc(t.Context(), f.store.Database(), func(tx pgx.Tx) error { _, err := f.service.feishu.Admit(t.Context(), tx, proof); return err })
				if err == nil {
					t.Fatal("stale proof admitted departed identity")
				}
				return
			}
			callback, _ := feishuLoginCallback(t, f, id)
			if when == "before login" {
				provider.membershipDeparted.Store(true)
			} else {
				provider.membershipBefore = func() { provider.membershipDeparted.Store(true) }
			}
			response := f.call(f.browser, "GET", callback, nil, nil)
			if response.status == 303 || strings.Contains(response.body, "SAMLResponse") {
				t.Fatal("departed identity authenticated")
			}
			assertFeishuDeparture(t, f, true)
		})
	}
}

type reportingFeishu struct {
	*testFeishu
	checkErr error
}

func (p *reportingFeishu) CheckAuthorization(context.Context, string, string) error {
	return p.checkErr
}

func TestFeishuSynchronizationWarningsAndRecovery(t *testing.T) {
	f, provider, _ := admittedFeishuFixture(t)
	upstream := &reportingFeishu{provider, fmt.Errorf("private credential: %w", feishu.ErrRateLimited)}
	apps, err := identity.NewFeishuApplications(f.store, providerKey(t, f), upstream)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	logger := slog.New(slog.NewJSONHandler(&out, nil))
	run := func() string {
		out.Reset()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		apps.RunSynchronization(ctx, func(r identity.SynchronizationReport) {
			r.Warn(logger)
			if r.Stage == "membership" {
				cancel()
			}
		})
		if ctx.Err() != context.Canceled {
			t.Fatal("membership batch was not reported")
		}
		if strings.Contains(out.String(), "private") || strings.Contains(out.String(), "cli_first") || strings.Contains(out.String(), "ou_example") {
			t.Fatal("disclosed upstream data")
		}
		return out.String()
	}
	provider.membershipError = fmt.Errorf("private response: %w", feishu.ErrPermissionDenied)
	lines := strings.Split(strings.TrimSpace(run()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"provider":"feishu"`) ||
		!strings.Contains(lines[0], `"stage":"application"`) || !strings.Contains(lines[0], `"rate_limited":1`) ||
		!strings.Contains(lines[1], `"stage":"membership"`) || !strings.Contains(lines[1], `"backoff":1`) ||
		!strings.Contains(lines[1], `"checked":0`) {
		t.Fatal(lines)
	}
	upstream.checkErr = nil
	if log := run(); strings.Count(log, "\n") != 1 || !strings.Contains(log, `"permission_denied":1`) || !strings.Contains(log, `"checked":1`) {
		t.Fatal(log)
	}
	provider.membershipError = errors.New("private network location")
	if log := run(); strings.Count(log, "\n") != 1 || !strings.Contains(log, `"upstream_unavailable":1`) {
		t.Fatal(log)
	}
	provider.membershipError = nil
	healthy := apps
	wrongKey := providerKey(t, f)
	wrongKey[0] ^= 1
	apps, err = identity.NewFeishuApplications(f.store, wrongKey, upstream)
	if err != nil {
		t.Fatal(err)
	}
	if log := run(); strings.Count(log, `"local_credentials":1`) != 2 || strings.Contains(log, "authorization_denied") {
		t.Fatal(log)
	}
	apps = healthy
	if log := run(); log != "" {
		t.Fatal("warned on recovery", log)
	}
	assertFeishuDeparture(t, f, false)
}

func TestFeishuMembershipWorkerPreservesDepartureOnRestart(t *testing.T) {
	f, provider, _ := admittedFeishuFixture(t)
	provider.membershipDeparted.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	f.service.feishu.RunSynchronization(ctx, func(result identity.SynchronizationReport) {
		if len(result.Failures) != 0 || result.Departed != 1 {
			t.Error(result)
		}
		cancel()
	})
	assertFeishuDeparture(t, f, true)
	restarted, err := identity.NewFeishuApplications(f.store, providerKey(t, f), provider)
	if err != nil {
		t.Fatal(err)
	}
	provider.membershipDeparted.Store(false)
	ctx, cancel = context.WithCancel(t.Context())
	restarted.RunSynchronization(ctx, func(result identity.SynchronizationReport) {
		if len(result.Failures) != 0 || result.Checked != 0 {
			t.Error(result)
		}
		cancel()
	})
	assertFeishuDeparture(t, f, true)
}

func TestFeishuDepartureDuringFinalIssuance(t *testing.T) {
	for _, protocol := range []string{"code", "refresh", "saml"} {
		t.Run(protocol, func(t *testing.T) {
			f, provider, _ := admittedFeishuFixture(t)
			var issue func() reply
			if protocol == "saml" {
				sp := enableSAML(t, f)
				page := samlPage(t, f, sp)
				issue = func() reply {
					return f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
				}
			} else {
				page, verifier := f.loginPage(exampleClientID, "openid offline_access")
				code := f.complete(page, f.member.ID)
				if protocol == "code" {
					issue = func() reply { return f.exchange(exampleClientID, code, verifier) }
				} else {
					response := f.exchange(exampleClientID, code, verifier)
					f.status(response, 200)
					token := jsonObject(t, response)["refresh_token"].(string)
					issue = func() reply { return f.refresh(exampleClientID, token, "") }
				}
			}
			result := duringIssuance(t, f, protocol, issue, func() {
				provider.membershipDeparted.Store(true)
				if _, err := f.service.feishu.ReconcileMemberships(t.Context()); err != nil {
					t.Fatal(err)
				}
			})
			if protocol == "saml" {
				if strings.Contains(result.body, "SAMLResponse") {
					t.Fatal("in-flight SAML issuance bypassed departure")
				}
			} else {
				f.status(result, 400)
			}
		})
	}
}

func TestFeishuMembershipBoundedRetriesVisitEveryAdmittedIdentity(t *testing.T) {
	f, provider, id := admittedFeishuFixture(t)
	for range identity.FeishuMembershipBatchSize + 1 {
		member, err := f.store.CreateMember(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, "Synthetic admitted employee")
		if err != nil {
			t.Fatal(err)
		}
		factor, err := f.store.EnsureFactor(t.Context(), "feishu", id, "ou_"+member.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.BindFactor(t.Context(), identity.OperatorPrincipal(), member.OrganizationID, member.ID, factor.ID); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		result, err := f.service.feishu.ReconcileMemberships(t.Context())
		if !errors.Is(err, identity.ErrFeishuReconciliationIncomplete) || result.Checked != identity.FeishuMembershipBatchSize {
			t.Fatal("unbounded or incorrectly classified batch", result, err)
		}
	}
	var attempts, departures int
	if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*) FILTER (WHERE attempted_at>'-infinity'),count(*) FILTER (WHERE departed) FROM feishu_memberships").Scan(&attempts, &departures); err != nil || attempts != identity.FeishuMembershipBatchSize+2 || departures != 0 {
		t.Fatal("failed identities starved later work", attempts, departures, err)
	}
	if provider.membershipCalls.Load() != 2*identity.FeishuMembershipBatchSize {
		t.Fatal("unexpected directory discovery")
	}
}

func TestFeishuDepartureEvidenceRemainsIndependentAcrossApplications(t *testing.T) {
	f, provider, first := admittedFeishuFixture(t)
	var grantID string
	if err := f.store.Database().QueryRow(t.Context(), "SELECT id FROM oidc_grants WHERE data->>'memberId'=$1", f.member.ID).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	enabled := true
	second, err := identity.NewManagementService(f.store, nil, f.service.feishu, 0).ConfigureProvider(t.Context(), identity.ManagementPrincipal(f.member.ID, grantID), f.member.OrganizationID, "feishu", "", identity.ProviderInput{DisplayName: "Second synthetic Feishu", TenantID: "example-tenant", ClientID: "cli_second", ClientSecret: config.RandomSecret(), Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(t.Context(), "feishu", second.ID, "ou_example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	departed := map[string]bool{"cli_first": true, "cli_second": false}
	provider.membershipResult = func(clientID, openID string) (bool, error) {
		if openID != "ou_example" {
			t.Fatal("foreign subject")
		}
		return departed[clientID], nil
	}
	if _, err := f.service.feishu.ReconcileMemberships(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertFeishuDeparture(t, f, true)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE feishu_applications SET enabled=false WHERE provider_id=$1", first); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.feishu.ReconcileMemberships(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertFeishuDeparture(t, f, true)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE feishu_applications SET enabled=true WHERE provider_id=$1", first); err != nil {
		t.Fatal(err)
	}
	departed["cli_first"], departed["cli_second"] = false, true
	if _, err := f.service.feishu.ReconcileMemberships(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertFeishuDeparture(t, f, true)
	if err := verifyFeishuReturn(t, f, f.service.feishu, first); err != nil {
		t.Fatal(err)
	}
	assertFeishuDeparture(t, f, false)
	departed["cli_second"] = false
	if err := verifyFeishuReturn(t, f, f.service.feishu, second.ID); err != nil {
		t.Fatal(err)
	}
	assertFeishuDeparture(t, f, false)
	unrelated, err := f.store.Member(t.Context(), identity.ParseKey[identity.Organization](f.otherMember.OrganizationID), identity.ParseKey[identity.Member](f.otherMember.ID))
	if err != nil || unrelated.Status != "active" {
		t.Fatal("reconciliation affected another organization", err)
	}
}

func TestFeishuMembershipRollbackKeepsEligibilityAndEvidenceTogether(t *testing.T) {
	f, provider, _ := admittedFeishuFixture(t)
	if _, err := f.store.Database().Exec(t.Context(), "ALTER TABLE members ADD CONSTRAINT synthetic_membership_failure CHECK (eligibility_revision=0) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	provider.membershipDeparted.Store(true)
	result, err := f.service.feishu.ReconcileMemberships(t.Context())
	if !errors.Is(err, identity.ErrFeishuReconciliationIncomplete) || result.Unavailable != 1 {
		t.Fatal(result, err)
	}
	assertFeishuDeparture(t, f, false)
	var checked bool
	if err := f.store.Database().QueryRow(t.Context(), "SELECT departed FROM feishu_memberships").Scan(&checked); err != nil || checked {
		t.Fatal("partial departure survived failed transaction", err)
	}
}

func TestFeishuDepartureWaitsForIssuanceCommit(t *testing.T) {
	f, provider, _ := admittedFeishuFixture(t)
	page, verifier := f.loginPage(exampleClientID, "openid offline_access")
	code := f.complete(page, f.member.ID)
	gate, err := f.store.Database().Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Release()
	if _, err := gate.Exec(t.Context(), "SELECT pg_advisory_lock(139140)"); err != nil {
		t.Fatal(err)
	}
	defer gate.Exec(context.Background(), "SELECT pg_advisory_unlock(139140)")
	if _, err := f.store.Database().Exec(t.Context(), `CREATE FUNCTION pause_feishu_issue() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(139140); RETURN NEW; END $$;
 CREATE TRIGGER pause_feishu_issue BEFORE INSERT ON oidc_access_tokens FOR EACH ROW EXECUTE FUNCTION pause_feishu_issue()`); err != nil {
		t.Fatal(err)
	}
	issuance := make(chan reply, 1)
	go func() { issuance <- f.exchange(exampleClientID, code, verifier) }()
	wait := func(query string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			var ready bool
			if err := f.store.Database().QueryRow(t.Context(), query).Scan(&ready); err != nil {
				t.Fatal(err)
			}
			if ready {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("operation did not reach commit boundary")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory')")
	provider.membershipDeparted.Store(true)
	reconciliation := make(chan error, 1)
	go func() { _, err := f.service.feishu.ReconcileMemberships(t.Context()); reconciliation <- err }()
	wait("SELECT count(*)>=2 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'")
	select {
	case err := <-reconciliation:
		t.Fatal("departure committed past in-flight issuance lock", err)
	default:
	}
	if _, err := gate.Exec(t.Context(), "SELECT pg_advisory_unlock(139140)"); err != nil {
		t.Fatal(err)
	}
	result := <-issuance
	f.status(result, 200)
	if err := <-reconciliation; err != nil {
		t.Fatal(err)
	}
	assertFeishuDeparture(t, f, true)
	f.status(f.userinfo(jsonObject(t, result)["access_token"].(string)), 401)
}

func TestFeishuDepartureBeforeAuthorizationCodePersistence(t *testing.T) {
	f, provider, _ := admittedFeishuFixture(t)
	page, _ := f.loginPage(exampleClientID, "openid offline_access")
	confirmed := f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	f.status(confirmed, 303)
	provider.membershipDeparted.Store(true)
	if _, err := f.service.feishu.ReconcileMemberships(t.Context()); err != nil {
		t.Fatal(err)
	}
	response := f.call(f.browser, "GET", confirmed.header.Get("Location"), nil, nil)
	location, err := url.Parse(response.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Query().Get("code") != "" {
		t.Fatal("departed identity received an authorization code")
	}
	var issued bool
	confirmationURL, err := url.Parse(confirmed.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Database().QueryRow(t.Context(), "SELECT code_hash IS NOT NULL FROM authentication_requests WHERE id=$1", confirmationURL.Query().Get("id")).Scan(&issued); err != nil || issued {
		t.Fatal("departure bypassed final code persistence check", err)
	}
}

func TestFeishuReleasedIdentity(t *testing.T) {
	f, _, id, page := feishuAccountFixture(t)
	f.status(f.call(f.browser, "GET", startFeishuAccount(f, page, id), nil, nil), 200)
	ctx, org, apps := t.Context(), f.member.OrganizationID, f.service.feishu
	verify := func() identity.FeishuProof {
		t.Helper()
		_, login, err := apps.LoginSource(ctx, org, id)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := apps.Verify(ctx, login, f.server.URL+feishuCallbackPath, "synthetic-code", config.RandomSecret())
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	admit := func(proof identity.FeishuProof) (identity.MemberAdmission, error) {
		var admission identity.MemberAdmission
		err := pgx.BeginFunc(ctx, f.store.Database(), func(tx pgx.Tx) error {
			var err error
			admission, err = apps.Admit(ctx, tx, proof)
			return err
		})
		return admission, err
	}
	previous, err := admit(verify())
	if err != nil || previous.MemberID != f.member.ID {
		t.Fatal("expected existing Member", err)
	}
	checkSubject := func(member string) {
		t.Helper()
		callback, verifier := feishuLoginCallback(t, f, id)
		response := f.call(f.browser, "GET", callback, nil, nil)
		f.status(response, 303)
		page := f.call(f.browser, "GET", response.header.Get("Location"), nil, nil)
		token := f.exchange(exampleClientID, f.complete(page, member), verifier)
		f.status(token, 200)
		if f.signedClaims(jsonObject(t, token)["id_token"].(string))["sub"] != member {
			t.Fatal("wrong Feishu subject")
		}
	}
	checkSubject(f.member.ID)
	stale := verify()
	if err = f.store.RevokeBinding(ctx, identity.OperatorPrincipal(), org, previous.MemberID, previous.Verification.Factor.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = admit(stale); !errors.Is(err, identity.ErrStaleVerification) {
		t.Fatal("old proof survived", err)
	}
	if _, err = f.store.Database().Exec(ctx, "UPDATE feishu_applications SET auto_create_members=false WHERE provider_id=$1", id); err != nil {
		t.Fatal(err)
	}
	if _, err = admit(verify()); !errors.Is(err, identity.ErrMemberCreationDisabled) {
		t.Fatal("creation policy ignored", err)
	}
	if _, err = f.store.Database().Exec(ctx, "UPDATE feishu_applications SET auto_create_members=true WHERE provider_id=$1", id); err != nil {
		t.Fatal(err)
	}
	next, err := admit(verify())
	if err != nil || next.MemberID == previous.MemberID || next.BindingID == previous.BindingID || next.Verification.Factor.ID == previous.Verification.Factor.ID {
		t.Fatal("expected a separate Member and binding", err)
	}
	checkSubject(next.MemberID)
}
