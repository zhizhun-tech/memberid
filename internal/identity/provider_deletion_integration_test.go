//go:build integration

package identity

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestProviderDeletionImpactAndIsolation(t *testing.T) {
	for _, kind := range []string{"feishu", "dingtalk"} {
		t.Run(kind, func(t *testing.T) {
			ctx, op := t.Context(), OperatorPrincipal()
			store, ding, org, key := applicationFixture(t)
			check := func() error { return nil }
			ding.checker = checkDingTalkFunc(func(context.Context, string, string, string) error { return check() })
			fei, err := NewFeishuApplications(store, key, checkFeishuFunc(func(context.Context, string, string) error { return check() }))
			if err != nil {
				t.Fatal(err)
			}
			service := NewManagementService(store, ding, fei, time.Hour)
			admin, phone := administratorMember(t, store, org.ID, 81)
			caller := administratorActor(t, store, admin, phone).Principal()
			other, _ := organizationAndMember(t, store)
			foreign, foreignPhone := administratorMember(t, store, other.ID, 82)
			foreignCaller := administratorActor(t, store, foreign, foreignPhone).Principal()
			enabled := true
			input := ProviderInput{DisplayName: "Selected", TenantID: "example-tenant", ClientID: "cli_selected", ClientSecret: "synthetic-provider-secret", Enabled: &enabled}
			create := func(org string, caller Principal, input ProviderInput) Provider {
				t.Helper()
				app, err := service.ConfigureProvider(ctx, caller, org, kind, "", input)
				if err != nil {
					t.Fatal(err)
				}
				return app
			}
			app := create(org.ID, caller, input)
			secondInput := input
			secondInput.ClientID = "cli_second"
			secondInput.DisplayName = "Other source"
			second := create(org.ID, caller, secondInput)
			secondInput.ClientID = "cli_foreign"
			foreignApp := create(other.ID, foreignCaller, secondInput)
			bind := func(orgID string, member Member, source Provider) Factor {
				t.Helper()
				factor, err := store.EnsureFactor(ctx, kind, source.ID, member.ID)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.BindFactor(ctx, op, orgID, member.ID, factor.ID); err != nil {
					t.Fatal(err)
				}
				return factor
			}
			only, err := store.CreateMember(ctx, op, org.ID, "Only external")
			if err != nil {
				t.Fatal(err)
			}
			otherMember, err := store.CreateMember(ctx, op, org.ID, "Another source")
			if err != nil {
				t.Fatal(err)
			}
			onlyFactor := bind(org.ID, only, app)
			bind(org.ID, admin, app)
			secondFactor := bind(org.ID, otherMember, second)
			foreignFactor := bind(other.ID, foreign, foreignApp)
			if kind == "feishu" {
				bind(org.ID, admin, second)
			}
			impact := func(affected, losing int) ProviderDeletionImpact {
				t.Helper()
				v, err := service.PreviewProviderDeletion(ctx, caller, org.ID, kind, app.ID)
				if err != nil || v.AffectedMembers != affected || v.LosingLastSignIn != losing || v.LosesLastAdministrator || v.OrganizationID != org.ID || v.ProviderID != app.ID || v.DisplayName != app.DisplayName {
					t.Fatal("impact", v, err)
				}
				return v
			}
			impact(2, 1)
			if err := store.SetAdministrator(ctx, op, org.ID, only.ID, true); err != nil {
				t.Fatal(err)
			}
			onlyCaller := administratorActor(t, store, only, onlyFactor).Principal()
			clearPreview := impact(2, 1)
			if err := store.SetAdministrator(ctx, op, org.ID, admin.ID, false); err != nil {
				t.Fatal(err)
			}
			blockedPreview, err := service.PreviewProviderDeletion(ctx, onlyCaller, org.ID, kind, app.ID)
			if err != nil || !blockedPreview.LosesLastAdministrator {
				t.Fatal("expected last-administrator warning despite a different organization's administrator", blockedPreview, err)
			}
			if err := service.DeleteProvider(ctx, onlyCaller, org.ID, kind, app.ID, clearPreview.Revision, clearPreview.AffectedMembers, clearPreview.LosingLastSignIn); !errors.Is(err, ErrImpactRequired) {
				t.Fatal("an earlier clear preview must not authorize deletion", err)
			}
			if err := store.SetAdministrator(ctx, op, org.ID, admin.ID, true); err != nil {
				t.Fatal(err)
			}
			if err := store.SetAdministrator(ctx, op, org.ID, only.ID, false); err != nil {
				t.Fatal(err)
			}
			if _, err := service.PreviewProviderDeletion(ctx, foreignCaller, org.ID, kind, app.ID); !errors.Is(err, ErrForbidden) {
				t.Fatal("foreign preview", err)
			}
			if err := service.DeleteProvider(ctx, foreignCaller, org.ID, kind, app.ID, app.Revision, 2, 1); !errors.Is(err, ErrForbidden) {
				t.Fatal("foreign deletion", err)
			}
			original := input
			input.ClientSecret = ""
			input.ExpectedRevision = app.Revision
			enabled = false
			disabled, err := service.ConfigureProvider(ctx, caller, org.ID, kind, app.ID, input)
			var review *AdministratorImpact
			if !errors.As(err, &review) || review.AffectedMembers != 2 || review.LosesOwnAccess || review.LosesLastAdministrator {
				t.Fatal("disable impact", err)
			}
			disabled, err = service.ConfigureProvider(ctx, caller.WithImpactConfirmation(review.Confirmation), org.ID, kind, app.ID, input)
			if err != nil {
				t.Fatal(err)
			}
			impact(2, 0)
			if _, err := store.BindFactor(ctx, op, org.ID, only.ID, onlyFactor.ID); !errors.Is(err, ErrIneligible) {
				t.Fatal("disabled source accepted binding", err)
			}
			table, _ := providerDeletionTable(org.ID, kind, app.ID)
			var hasSecret bool
			if err := store.pool.QueryRow(ctx, "SELECT octet_length(secret_ciphertext)>0 FROM "+table+" WHERE provider_id=$1", app.ID).Scan(&hasSecret); err != nil || !hasSecret {
				t.Fatal("disabled source lost credential", err)
			}
			enabled = true
			input.ExpectedRevision = disabled.Revision
			if _, err := service.ConfigureProvider(ctx, caller, org.ID, kind, app.ID, input); err != nil {
				t.Fatal(err)
			}
			current := impact(2, 1)
			if err := service.DeleteProvider(ctx, caller, org.ID, kind, app.ID, current.Revision, 1, 1); !errors.Is(err, ErrConflict) {
				t.Fatal("stale impact", err)
			}
			// Complete deletion while a credential update is awaiting its upstream check.
			check = func() error {
				return service.DeleteProvider(ctx, caller.WithImpactConfirmation(current.Confirmation), org.ID, kind, app.ID, current.Revision, 2, 1)
			}
			rotate := original
			rotate.ExpectedRevision = current.Revision
			rotate.ClientSecret = "synthetic-replacement-secret"
			if _, err := service.ConfigureProvider(ctx, caller, org.ID, kind, app.ID, rotate); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrConflict) {
				t.Fatal("in-flight configuration revived deleted source", err)
			}
			check = func() error { return nil }
			if err := service.DeleteProvider(ctx, caller, org.ID, kind, app.ID, current.Revision, 2, 1); err != nil {
				t.Fatal("retry deletion", err)
			}
			if err := store.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM "+table+" WHERE provider_id=$1)", app.ID).Scan(&hasSecret); err != nil || hasSecret {
				t.Fatal("deleted credential row", err)
			}
			if _, err := service.PreviewProviderDeletion(ctx, caller, org.ID, kind, app.ID); !errors.Is(err, ErrNotFound) {
				t.Fatal("deleted source still visible", err)
			}
			var count int
			err = store.pool.QueryRow(ctx, `SELECT count(*) FROM management_events WHERE actor=$1 AND organization_id=$2 AND action='provider.delete' AND changes->>'providerId'=$3 AND snapshot->>'targetName'=$4`, admin.ID, org.ID, app.ID, app.DisplayName).Scan(&count)
			if err != nil || count != 1 {
				t.Fatal("delete audit", count, err)
			}
			if _, err := store.pool.Exec(ctx, "DELETE FROM management_events WHERE action='provider.delete' AND changes->>'providerId'=$1", app.ID); err != nil {
				t.Fatal(err)
			}
			wrongKind := "feishu"
			if kind == wrongKind {
				wrongKind = "dingtalk"
			}
			for _, tc := range []struct {
				principal     Principal
				org, kind, id string
				want          error
			}{
				{caller, org.ID, kind, app.ID, nil},
				{caller, org.ID, wrongKind, app.ID, ErrNotFound},
				{foreignCaller, other.ID, kind, app.ID, ErrNotFound},
				{foreignCaller, org.ID, kind, app.ID, ErrForbidden},
				{caller, org.ID, kind, "019535d9-3df7-49fb-b466-fa907fa17f9b", ErrNotFound},
				{caller, org.ID, kind, "019535d9-3df7-79fb-b466-fa907fa17f9b", ErrInvalid},
			} {
				if err := service.DeleteProvider(ctx, tc.principal, tc.org, tc.kind, tc.id, current.Revision, 2, 1); !errors.Is(err, tc.want) {
					t.Fatalf("retry without audit history for %s: got %v, want %v", tc.kind, err, tc.want)
				}
			}
			if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM management_events WHERE action='provider.delete'").Scan(&count); err != nil || count != 0 {
				t.Fatal("retry recorded another deletion", count, err)
			}
			for _, v := range []struct {
				m        Member
				f        Factor
				eligible bool
			}{{only, onlyFactor, false}, {otherMember, secondFactor, true}, {foreign, foreignFactor, true}, {admin, phone, true}} {
				eligibility, err := store.Eligibility(ctx, v.m.OrganizationID, v.m.ID, v.f.ID, v.f.Type)
				if err != nil || eligibility.Eligible != v.eligible {
					t.Fatal("affected wrong method", v.f.Type, err)
				}
			}
			replacement := create(org.ID, caller, original)
			if replacement.ID == app.ID {
				t.Fatal("reused source ID")
			}
			bind(org.ID, only, replacement)
			bindings, err := store.Bindings(ctx, org.ID, only.ID)
			if err != nil || len(bindings) != 2 {
				t.Fatal("explicit relink lost historical binding", err)
			}
			for _, b := range bindings {
				if (b.FactorID == onlyFactor.ID) != (b.Status == "revoked") {
					t.Fatal("wrong binding after explicit relink")
				}
			}
		})
	}
}
