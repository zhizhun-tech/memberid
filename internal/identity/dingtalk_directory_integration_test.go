//go:build integration

package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

type directoryDingTalkFunc func(context.Context, string, string, string, string) (dingtalk.Member, error)

func (fn directoryDingTalkFunc) VerifyMember(ctx context.Context, corp, client, secret string, subject dingtalk.Subject, _ *directory.Fields) (dingtalk.Member, error) {
	return fn(ctx, corp, client, secret, subject.UnionID)
}

func TestDirectoryDistinguishesOutageFromContradiction(t *testing.T) {
	for _, test := range []struct {
		name        string
		providerErr error
		employee    string
		want        DingTalkReconciliation
	}{
		{name: "verified", want: DingTalkReconciliation{Present: 1}},
		{name: "outage", providerErr: dingtalk.ErrUnavailable, want: DingTalkReconciliation{Unavailable: 1}},
		{name: "external contact", providerErr: dingtalk.ErrNotMember, want: DingTalkReconciliation{Departed: 1}},
		{name: "conflicting identity", providerErr: dingtalk.ErrIdentityConflict, want: DingTalkReconciliation{Conflicts: 1}},
		{name: "changed employee", employee: "different-employee", want: DingTalkReconciliation{Conflicts: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, _, dir, _, app, member := reconciliationFixture(t)
			dir.provider = directoryDingTalkFunc(func(ctx context.Context, corp, client, secret, union string) (dingtalk.Member, error) {
				if corp != app.CorpID || client != app.ClientID || secret == "" || union != "example-union" {
					t.Fatal("wrong directory context")
				}
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 15*time.Second {
					t.Fatal("unbounded directory lookup")
				}
				employee := "example-employee"
				if test.employee != "" {
					employee = test.employee
				}
				return dingtalk.Member{UnionID: union, UserID: employee}, test.providerErr
			})
			got, err := dir.Reconcile(t.Context(), app.OrganizationID)
			if got.Checked != 1 || got.Present != test.want.Present || got.Departed != test.want.Departed || got.Conflicts != test.want.Conflicts || got.Unavailable != test.want.Unavailable {
				t.Fatal("unexpected outcome", got, err)
			}
			if got.Unavailable+got.Conflicts > 0 {
				if !errors.Is(err, ErrSynchronizationIncomplete) {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			snap, err := readDirectorySnapshot(t.Context(), store.pool, app.OrganizationID, member.ID)
			if err != nil || snap.externalDeparture != (got.Departed == 1) {
				t.Fatal("wrong departure state", err)
			}
		})
	}
}

func TestDirectoryPhoneWithoutVerifiedExternalIdentity(t *testing.T) {
	store, apps, organization, _ := applicationFixture(t)
	member, err := store.CreateMember(t.Context(), OperatorPrincipal(), organization.ID, "Example Member")
	if err != nil {
		t.Fatal(err)
	}
	directory, err := NewDingTalkDirectory(apps, directoryDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
		t.Fatal("unlinked phone Member contacted DingTalk")
		return dingtalk.Member{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	phone := boundPhone(t, store, organization.ID, member.ID, "+12025550120")
	for _, state := range []string{"unconfigured", "explicit prebinding", "revoked prebinding"} {
		t.Run(state, func(t *testing.T) {
			if state == "explicit prebinding" {
				app, err := apps.Configure(t.Context(), OperatorPrincipal(), organization.ID, DingTalkApplicationInput{CorpID: "example-corp", ClientID: "example-client", ClientSecret: "synthetic-secret"})
				if err != nil {
					t.Fatal(err)
				}
				factor, err := store.EnsureFactor(t.Context(), "dingtalk", app.ProviderID, "example-union")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.BindFactor(t.Context(), OperatorPrincipal(), organization.ID, member.ID, factor.ID); err != nil {
					t.Fatal(err)
				}
			}
			if state == "revoked prebinding" {
				bindings, err := store.Bindings(t.Context(), organization.ID, member.ID)
				if err != nil || len(bindings) != 2 {
					t.Fatal(err)
				}
				for _, b := range bindings {
					if b.FactorID == phone.ID {
						continue
					}
					if err := store.RevokeBinding(t.Context(), OperatorPrincipal(), organization.ID, member.ID, b.FactorID); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := directory.reconcileAll(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			eligible, err := store.Eligibility(t.Context(), organization.ID, member.ID, phone.ID, "phone")
			if err != nil || !eligible.Eligible {
				t.Fatal("independent phone was unavailable", err)
			}
		})
	}
}

func TestDirectoryKeepsNewerDepartmentEvidence(t *testing.T) {
	store, apps, directory, _, app, member := reconciliationFixture(t)
	ctx := t.Context()
	slow, err := NewDingTalkDirectory(apps, directoryDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
		if _, err := directory.Reconcile(ctx, app.OrganizationID); err != nil {
			t.Fatal(err)
		}
		return dingtalk.Member{UnionID: "example-union", UserID: "example-employee", DepartmentIDs: []string{"older"}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := slow.Reconcile(ctx, app.OrganizationID); err != nil {
		t.Fatal(err)
	}
	var departments string
	if err := store.pool.QueryRow(ctx, "SELECT department_ids::text FROM dingtalk_identities WHERE member_id=$1", member.ID).Scan(&departments); err != nil || departments != "[]" {
		t.Fatal("late confirmation overwrote newer department evidence", departments, err)
	}
}

func TestDirectoryCredentialFailurePreservesStoredEligibility(t *testing.T) {
	store, _, dir, verifier, app, member := reconciliationFixture(t)
	ctx := t.Context()
	phone := boundPhone(t, store, app.OrganizationID, member.ID, "+12025550103")
	if _, err := store.pool.Exec(ctx, "UPDATE dingtalk_applications SET secret_ciphertext=$2 WHERE organization_id=$1", app.OrganizationID, []byte("synthetic-invalid-ciphertext")); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Reconcile(ctx, app.OrganizationID); !errors.Is(err, ErrProviderConfiguration) {
		t.Fatal("unreadable credentials", err)
	}
	if _, err := verifier.Verify(ctx, app.LoginContext(), "synthetic-code"); !errors.Is(err, ErrProviderConfiguration) {
		t.Fatal("fresh verification skipped credentials", err)
	}
	if e, err := store.Eligibility(ctx, app.OrganizationID, member.ID, phone.ID, "phone"); err != nil || !e.Eligible {
		t.Fatal("credential outage disabled phone", err)
	}
}
