//go:build integration

package identity

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

type checkFeishuFunc func(context.Context, string, string) error

func (fn checkFeishuFunc) CheckAuthorization(ctx context.Context, client, secret string) error {
	return fn(ctx, client, secret)
}
func (fn checkFeishuFunc) Membership(context.Context, string, string, string, *directory.Username) (bool, error) {
	return false, feishu.ErrUnavailable
}
func (fn checkFeishuFunc) Login(context.Context, string, string, string, string, string) (feishu.Profile, error) {
	return feishu.Profile{}, feishu.ErrUnavailable
}

func TestProviderSaveAuthorizationAfterVerification(t *testing.T) {
	for _, kind := range []string{"dingtalk", "feishu"} {
		t.Run(kind, func(t *testing.T) {
			s, dingTalk, org, key := applicationFixture(t)
			otherOrg, _ := organizationAndMember(t, s)
			local, factor := administratorMember(t, s, org.ID, 91)
			administratorMember(t, s, org.ID, 92)
			principal := administratorActor(t, s, local, factor).Principal()
			calls := 0
			onCheck := func() error { calls++; return nil }
			dingTalk.checker = checkDingTalkFunc(func(context.Context, string, string, string) error { return onCheck() })
			feishuApps, err := NewFeishuApplications(s, key, checkFeishuFunc(func(context.Context, string, string) error { return onCheck() }))
			if err != nil {
				t.Fatal(err)
			}
			enabled := true
			input := ProviderInput{DisplayName: "Example provider", TenantID: "example-tenant", ClientID: "cli_example", ClientSecret: "synthetic-provider-secret", Enabled: &enabled}
			if _, err := NewManagementService(s, dingTalk, feishuApps, 90*24*time.Hour).ConfigureProvider(t.Context(), principal, otherOrg.ID, kind, "", input); !errors.Is(err, ErrForbidden) || calls != 0 {
				t.Fatal("cross-organization provider call", calls, err)
			}
			if _, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Providers(t.Context(), principal, otherOrg.ID); !errors.Is(err, ErrForbidden) {
				t.Fatal(err)
			}
			created, err := NewManagementService(s, dingTalk, feishuApps, 90*24*time.Hour).ConfigureProvider(t.Context(), principal, org.ID, kind, "", input)
			if err != nil || calls != 1 || created.AutoCreateMembers {
				t.Fatal(created, calls, err)
			}
			enabled = false
			input.AutoCreateMembers = new(true)
			input.DisplayName, input.ClientSecret, input.ExpectedRevision = "Disabled provider", "", created.Revision
			updated, err := NewManagementService(s, dingTalk, feishuApps, 90*24*time.Hour).ConfigureProvider(t.Context(), principal, org.ID, kind, created.ID, input)
			if err != nil || updated.Enabled || !updated.AutoCreateMembers || updated.DisplayName != input.DisplayName {
				t.Fatal(updated, err)
			}
			providers, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Providers(t.Context(), principal, org.ID)
			if err != nil || len(providers) != 1 || providers[0].ID != created.ID || !providers[0].AutoCreateMembers {
				t.Fatal(providers, err)
			}
			enabled = true
			input.DisplayName, input.ClientSecret, input.ExpectedRevision = "Must not be saved", "synthetic-new-provider-secret", updated.Revision
			onCheck = func() error {
				calls++
				return s.SetAdministrator(t.Context(), OperatorPrincipal(), org.ID, local.ID, false)
			}
			if _, err := NewManagementService(s, dingTalk, feishuApps, 90*24*time.Hour).ConfigureProvider(t.Context(), principal, org.ID, kind, created.ID, input); !errors.Is(err, ErrForbidden) {
				t.Fatal("revoked during verification but saved", err)
			}
			providers, err = s.Providers(t.Context(), org.ID)
			if err != nil || len(providers) != 1 || providers[0].ID != updated.ID || providers[0].DisplayName != updated.DisplayName || providers[0].Enabled || providers[0].Revision != updated.Revision || calls != 2 {
				t.Fatal("denied configuration changed stored provider", providers, calls, err)
			}
			events, err := s.ManagementEvents(t.Context(), org.ID, "", 0)
			if err != nil {
				t.Fatal(err)
			}
			configurations := 0
			for _, event := range events {
				if event.Action == "provider.configure" {
					configurations++
					var changes, previous map[string]any
					if err := json.Unmarshal(event.Changes, &changes); err != nil {
						t.Fatal(err)
					}
					if err := json.Unmarshal(event.Previous, &previous); err != nil {
						t.Fatal(err)
					}
					if event.Snapshot.ActorName != local.DisplayName || event.Snapshot.OrganizationName != org.DisplayName || event.Snapshot.TargetName != changes["displayName"] {
						t.Fatal("provider snapshot", event)
					}
					if changes["created"] == false && (previous["displayName"] != created.DisplayName || previous["enabled"] != true || changes["enabled"] != false || previous["autoCreateMembers"] != false || changes["autoCreateMembers"] != true) {
						t.Fatal("provider previous values", previous, changes)
					}
					if changes["created"] == true && (len(previous) != 0 || event.Snapshot.TargetName != created.DisplayName) {
						t.Fatal("provider creation history changed", event)
					}
					encoded, err := json.Marshal(event)
					if err != nil || strings.Contains(string(encoded), "synthetic-") {
						t.Fatal("credential entered audit", err)
					}
				}
			}
			if configurations != 2 {
				t.Fatal("denied save created success audit", configurations)
			}
		})
	}
}

func TestProviderStatusReviewsLastAdministrator(t *testing.T) {
	for _, action := range []string{"disable", "delete"} {
		t.Run(action, func(t *testing.T) {
			s, apps, org, _ := applicationFixture(t)
			app, err := apps.Configure(t.Context(), OperatorPrincipal(), org.ID, DingTalkApplicationInput{CorpID: "example-corp", ClientID: "example-client", ClientSecret: "synthetic-provider-secret"})
			if err != nil {
				t.Fatal(err)
			}
			member, err := s.CreateMember(t.Context(), OperatorPrincipal(), org.ID, "Provider administrator")
			if err != nil {
				t.Fatal(err)
			}
			factor, err := s.EnsureFactor(t.Context(), "dingtalk", app.ProviderID, "example-union")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.BindFactor(t.Context(), OperatorPrincipal(), org.ID, member.ID, factor.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.SetAdministrator(t.Context(), OperatorPrincipal(), org.ID, member.ID, true); err != nil {
				t.Fatal(err)
			}
			principal := administratorActor(t, s, member, factor).Principal()
			enabled := false
			input := ProviderInput{DisplayName: "Reviewed change", TenantID: app.CorpID, ClientID: app.ClientID, Enabled: &enabled, ExpectedRevision: app.Revision}
			var disable, remove *AdministratorImpact
			if _, err := NewManagementService(s, apps, nil, 90*24*time.Hour).ConfigureProvider(t.Context(), principal, org.ID, "dingtalk", app.ProviderID, input); !errors.As(err, &disable) || !disable.LosesOwnAccess || !disable.LosesLastAdministrator {
				t.Fatal(err)
			}
			service := NewManagementService(s, apps, nil, 0)
			if err := service.DeleteProvider(t.Context(), principal.WithImpactConfirmation(disable.Confirmation), org.ID, "dingtalk", app.ProviderID, app.Revision, 1, 1); !errors.As(err, &remove) || !remove.LosesLastAdministrator || !remove.LosesOwnAccess {
				t.Fatal("disable review authorized deletion", err)
			}
			current, err := apps.Inspect(t.Context(), org.ID)
			if err != nil || !current.Enabled || current.Revision != app.Revision || current.DisplayName != app.DisplayName {
				t.Fatal("denied status update was not atomic", current, err)
			}
			if action == "disable" {
				_, err = service.ConfigureProvider(t.Context(), principal.WithImpactConfirmation(disable.Confirmation), org.ID, "dingtalk", app.ProviderID, input)
			} else {
				err = service.DeleteProvider(t.Context(), principal.WithImpactConfirmation(remove.Confirmation), org.ID, "dingtalk", app.ProviderID, app.Revision, 1, 1)
			}
			if err != nil {
				t.Fatal(err)
			}
			status, err := s.AdministratorStatus(t.Context(), OperatorPrincipal(), org.ID)
			if err != nil || status.Available != 0 {
				t.Fatal(status, err)
			}
		})
	}
}

func TestProviderCredentialCheckIsReadOnlyAndScoped(t *testing.T) {
	for _, kind := range []string{"feishu", "dingtalk"} {
		t.Run(kind, func(t *testing.T) {
			s, dingTalk, org, key := applicationFixture(t)
			otherOrg, _ := organizationAndMember(t, s)
			member, factor := administratorMember(t, s, org.ID, 91)
			administratorMember(t, s, org.ID, 92)
			principal := administratorActor(t, s, member, factor).Principal()
			calls := 0
			onCheck := func() error { calls++; return nil }
			dingTalk.checker = checkDingTalkFunc(func(context.Context, string, string, string) error { return onCheck() })
			feishuApps, err := NewFeishuApplications(s, key, checkFeishuFunc(func(context.Context, string, string) error { return onCheck() }))
			if err != nil {
				t.Fatal(err)
			}
			service := NewManagementService(s, dingTalk, feishuApps, time.Hour)
			enabled := false
			input := ProviderInput{DisplayName: "Example check", TenantID: "example-tenant", ClientID: "cli_example", ClientSecret: "synthetic-provider-secret", Enabled: &enabled}
			app, err := service.ConfigureProvider(t.Context(), principal, org.ID, kind, "", input)
			if err != nil {
				t.Fatal(err)
			}
			eventsBefore, _ := s.ManagementEvents(t.Context(), org.ID, "", 0)
			before, _ := s.Providers(t.Context(), org.ID)
			calls = 0
			if _, err := service.CheckProviderCredentials(t.Context(), principal, otherOrg.ID, kind, app.ID); !errors.Is(err, ErrForbidden) || calls != 0 {
				t.Fatal("foreign check", err, calls)
			}
			if _, err := service.CheckProviderCredentials(t.Context(), OperatorPrincipal(), org.ID, kind, app.ID); !errors.Is(err, ErrForbidden) || calls != 0 {
				t.Fatal("operator entered console boundary", err, calls)
			}
			for _, tc := range []struct {
				status string
				err    error
			}{{"accepted", nil}, {"denied", feishu.ErrAuthorizationDenied}, {"unavailable", errors.New("private synthetic-provider-secret upstream response")}} {
				onCheck = func() error { calls++; return tc.err }
				result, err := service.CheckProviderCredentials(t.Context(), principal, org.ID, kind, app.ID)
				if err != nil || result.Status != tc.status || result.Revision != app.Revision || result.CheckedAt.IsZero() {
					t.Fatal(result, err)
				}
				encoded, _ := json.Marshal(result)
				if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "private") {
					t.Fatal("upstream data leaked")
				}
			}
			after, _ := s.Providers(t.Context(), org.ID)
			eventsAfter, _ := s.ManagementEvents(t.Context(), org.ID, "", 0)
			if len(after) != 1 || before[0] != after[0] || len(eventsBefore) != len(eventsAfter) {
				t.Fatal("check changed provider or history")
			}
			onCheck = func() error {
				input.ExpectedRevision, input.ClientSecret, input.DisplayName = app.Revision, "", "Changed during check"
				_, err := service.ConfigureProvider(t.Context(), principal, org.ID, kind, app.ID, input)
				return err
			}
			if _, err := service.CheckProviderCredentials(t.Context(), principal, org.ID, kind, app.ID); !errors.Is(err, ErrConflict) {
				t.Fatal("stale result", err)
			}
			onCheck = func() error { return s.SetAdministrator(t.Context(), OperatorPrincipal(), org.ID, member.ID, false) }
			if _, err := service.CheckProviderCredentials(t.Context(), principal, org.ID, kind, app.ID); !errors.Is(err, ErrForbidden) {
				t.Fatal("authority revoked during check", err)
			}
		})
	}
}

func TestSystemProviderCannotOptIntoAutomaticAdmission(t *testing.T) {
	store, apps, _, _ := applicationFixture(t)
	system := store.SystemOrganizationID()
	member, factor := administratorMember(t, store, system, 93)
	principal := administratorActor(t, store, member, factor).Principal()
	input := ProviderInput{DisplayName: "Example", TenantID: "example-corp", ClientID: "example-client", ClientSecret: "synthetic-provider-secret", Enabled: new(true), AutoCreateMembers: new(true)}
	if _, err := NewManagementService(store, apps, nil, 0).ConfigureProvider(t.Context(), principal, system, "dingtalk", "", input); !errors.Is(err, ErrInvalid) {
		t.Fatal("system source accepted automatic admission", err)
	}
}
