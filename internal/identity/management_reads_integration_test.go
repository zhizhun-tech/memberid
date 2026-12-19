//go:build integration

package identity

import (
	"errors"
	"testing"
	"time"
)

func TestManagementReadServicesEnforceScope(t *testing.T) {
	s := testStore(t)
	org, target := organizationAndMember(t, s)
	otherOrg, otherTarget := organizationAndMember(t, s)
	local, factor := administratorMember(t, s, org.ID, 81)
	platform, platformFactor := administratorMember(t, s, s.SystemOrganizationID(), 82)
	administratorMember(t, s, otherOrg.ID, 83)
	actor := administratorActor(t, s, local, factor)
	// Presentation fields cannot select the navigation organization or role.
	actor.OrganizationID, actor.Platform = otherOrg.ID, true
	principal := actor.Principal()
	platformPrincipal := administratorActor(t, s, platform, platformFactor).Principal()
	service := NewManagementService(s, nil, nil, 90*24*time.Hour)
	navigation, err := service.Organizations(t.Context(), principal, "", 50)
	if err != nil || len(navigation.Items) != 1 || navigation.Items[0].ID != org.ID {
		t.Fatal(navigation, err)
	}
	last, err := service.Organizations(t.Context(), principal, org.ID, 1)
	if err != nil || len(last.Items) != 0 || last.NextAfter != "" {
		t.Fatal("local navigation repeated an organization past its cursor", last, err)
	}
	for _, p := range []Principal{principal, platformPrincipal} {
		if _, err := service.Organizations(t.Context(), p, "mbr_"+target.ID, 1); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted a prefixed organization cursor", err)
		}
	}
	all, err := service.Organizations(t.Context(), platformPrincipal, "", 50)
	if err != nil || len(all.Items) != 3 {
		t.Fatal(all, err)
	}
	page, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Members(t.Context(), principal, org.ID, "", 1, MemberDirectoryFilter{})
	if err != nil || len(page.Items) != 1 || page.NextAfter == "" || len(page.AdministratorIDs) != 1 || page.AdministratorIDs[0] != local.ID {
		t.Fatal(page, err)
	}
	detail, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Member(t.Context(), principal, org.ID, local.ID)
	if err != nil || detail.Member.ID != local.ID || len(detail.Bindings) != 1 || len(detail.AdministratorIDs) != 1 {
		t.Fatal(detail, err)
	}
	empty, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Member(t.Context(), principal, org.ID, target.ID)
	if err != nil || empty.Member.ID != target.ID || len(empty.Bindings) != 0 {
		t.Fatal("Member without bindings was not readable", empty, err)
	}
	missingID, err := NewID(MemberKind)
	if err != nil {
		t.Fatal(err)
	}
	missing, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Member(t.Context(), principal, org.ID, missingID)
	if !errors.Is(err, ErrNotFound) || missing.Member.ID != "" {
		t.Fatal("missing Member became an empty binding collection", missing, err)
	}
	if _, err := s.Bindings(t.Context(), org.ID, missingID); !errors.Is(err, ErrNotFound) {
		t.Fatal("raw bindings lost its existence check", err)
	}
	rejected, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Member(t.Context(), principal, org.ID, otherTarget.ID)
	if !errors.Is(err, ErrNotFound) || rejected.Member.ID != "" || len(rejected.AdministratorIDs) != 0 {
		t.Fatal("forged member ownership", rejected, err)
	}
	for _, read := range []func() error{
		func() error {
			_, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Organization(t.Context(), principal, otherOrg.ID)
			return err
		},
		func() error {
			_, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Members(t.Context(), principal, otherOrg.ID, "", 50, MemberDirectoryFilter{})
			return err
		},
		func() error {
			_, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Member(t.Context(), principal, otherOrg.ID, otherTarget.ID)
			return err
		},
		func() error {
			_, err := NewManagementService(s, nil, nil, 90*24*time.Hour).MemberDirectory(t.Context(), principal, "", 50, MemberDirectoryFilter{})
			return err
		},
		func() error {
			_, err := NewManagementService(s, nil, nil, 90*24*time.Hour).History(t.Context(), principal, HistoryFilter{OrganizationID: otherOrg.ID})
			return err
		},
		func() error {
			_, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Organization(t.Context(), OperatorPrincipal(), org.ID)
			return err
		},
		func() error {
			_, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Members(t.Context(), Principal{}, org.ID, "", 50, MemberDirectoryFilter{})
			return err
		},
	} {
		if err := read(); !errors.Is(err, ErrForbidden) {
			t.Fatal("service read escaped principal scope", err)
		}
	}
	events, err := NewManagementService(s, nil, nil, 90*24*time.Hour).History(t.Context(), principal, HistoryFilter{})
	if err != nil || len(events) != 1 || events[0].OrganizationID != org.ID {
		t.Fatal(events, err)
	}
	filtered, err := NewManagementService(s, nil, nil, 90*24*time.Hour).History(t.Context(), principal, HistoryFilter{MemberID: otherTarget.ID})
	if err != nil || len(filtered) != 0 {
		t.Fatal("Member filter widened event scope", filtered, err)
	}
	global, err := NewManagementService(s, nil, nil, 90*24*time.Hour).History(t.Context(), platformPrincipal, HistoryFilter{})
	if err != nil || len(global) != 4 || global[3].Action != "database.initialize" {
		t.Fatal(global, err)
	}
	directory, err := NewManagementService(s, nil, nil, 90*24*time.Hour).MemberDirectory(t.Context(), platformPrincipal, "", 50, MemberDirectoryFilter{})
	if err != nil || len(directory.Items) != 5 {
		t.Fatal(directory, err)
	}
	administratorMember(t, s, org.ID, 84)
	if err := NewManagementService(s, nil, nil, 90*24*time.Hour).SetAdministrator(t.Context(), platformPrincipal, org.ID, local.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Member(t.Context(), principal, org.ID, target.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("revoked assignment retained read access", err)
	}
	if _, err := NewManagementService(s, nil, nil, 90*24*time.Hour).Organizations(t.Context(), principal, "", 50); !errors.Is(err, ErrForbidden) {
		t.Fatal("revoked assignment retained navigation", err)
	}
}
