package identity

import (
	"errors"
	"testing"
	"time"
)

func TestManagementServiceRejectsOtherEntryContexts(t *testing.T) {
	store := &Store{}
	service := NewManagementService(store, nil, nil, 90*24*time.Hour)
	org, _ := NewID(OrganizationKind)
	member, _ := NewID(MemberKind)
	factor, _ := NewID(FactorKind)
	account := AccountPrincipal("session", member, factor, "00000000-0000-4000-8000-000000000001")
	for _, principal := range []Principal{{}, OperatorPrincipal(), account} {
		operations := []func() error{
			func() error { _, err := service.CurrentAdministrator(t.Context(), principal); return err },
			func() error { return service.CheckIdentitySwitch(t.Context(), principal, "", "", member) },
			func() error { _, err := service.ConsoleIdentities(t.Context(), principal, "", 50); return err },
			func() error { return service.CheckConsoleIdentity(t.Context(), principal, member, "") },
			func() error { _, err := service.SAMLServiceProviders(t.Context(), principal, org, "", 50); return err },
			func() error {
				_, err := service.SAMLServiceProvider(t.Context(), principal, org, "example-sp")
				return err
			},
			func() error {
				_, err := service.PutSAMLServiceProvider(t.Context(), principal, SAMLServiceProvider{})
				return err
			},
			func() error {
				_, err := service.RetireSAMLServiceProvider(t.Context(), principal, org, "example-sp", 1)
				return err
			},
			func() error { _, err := service.Organizations(t.Context(), principal, "", 50); return err },
			func() error { _, err := service.Member(t.Context(), principal, org, member); return err },
			func() error {
				_, err := service.Manage(t.Context(), principal, "member.update", org, member, ManagementChange{})
				return err
			},
			func() error { return service.SetAdministrator(t.Context(), principal, org, member, true) },
			func() error {
				_, err := service.ConfigureProvider(t.Context(), principal, org, "dingtalk", "", ProviderInput{})
				return err
			},
		}
		for index, operation := range operations {
			if err := operation(); !errors.Is(err, ErrForbidden) {
				t.Fatalf("entry context %d, operation %d: %v", principal.kind, index, err)
			}
		}
	}
	if err := store.SetAdministrator(t.Context(), ManagementPrincipal(member, "grant"), org, member, true); !errors.Is(err, ErrForbidden) {
		t.Fatal("Member acquired the operator-only assignment entry", err)
	}
}
