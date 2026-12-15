//go:build integration

package oidcprovider

import (
	"bufio"
	"context"
	"io"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"github.com/zhizhun-tech/memberid/internal/managementcli"
)

func TestManagementCLIAndConsole(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	op := identity.OperatorPrincipal()
	if err := f.store.SetAdministrator(ctx, op, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	backup, err := f.store.CreateMember(ctx, op, f.member.OrganizationID, "Second administrator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.SetMemberPassword(ctx, op, backup.OrganizationID, backup.ID, "second"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, op, backup.OrganizationID, backup.ID, true); err != nil {
		t.Fatal(err)
	}
	console := consoleFixture(t, f)
	consoleLogin(t, f, console, f.member.ID)
	csrf := consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
	base := "/api/organizations/" + f.member.OrganizationID + "/members"
	consoleJSON(t, f, console, "POST", base, csrf, `{"displayName":"Console creation"}`, 200)
	consoleJSON(t, f, console, "POST", "/api/organizations/"+f.otherMember.OrganizationID+"/members", csrf, `{"displayName":"Denied"}`, 403)
	reg, err := f.store.CreateOIDCClient(ctx, op, identity.OIDCClientRegistration{OwnerOrganizationID: f.store.SystemOrganizationID(), System: true, Client: identity.OIDCClient{SubjectKind: "member", ManagementAccess: true, ManagementCLI: true, RedirectURIs: []string{identity.ManagementCLIRedirect}}}, identity.OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(managementapi.BearerHandler(identity.NewManagementService(f.store, nil, nil, 0), f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
	defer api.Close()
	file := filepath.Join(t.TempDir(), "session.json")
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() {
		defer writer.Close()
		done <- managementcli.Run(ctx, []string{"login", "--fresh", "--session", file, "--issuer", f.server.URL, "--api", api.URL, "--client-id", reg.ClientID}, nil, io.Discard, writer)
	}()
	scanner := bufio.NewScanner(reader)
	if !scanner.Scan() || !scanner.Scan() {
		t.Fatal("missing sign-in URL")
	}
	auth := f.call(f.browser, "GET", scanner.Text(), nil, nil)
	f.status(auth, 302)
	page := f.selectOrganization(f.call(f.browser, "GET", auth.header.Get("Location"), nil, nil), f.member.OrganizationID)
	if !strings.Contains(page.body, `id="phone"`) {
		t.Fatal("--fresh reused an existing login")
	}
	if _, err := f.store.Database().Exec(ctx, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
	page = f.verifyPhone(page)
	accept := f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	f.status(accept, 303)
	redirect := f.call(f.browser, "GET", accept.header.Get("Location"), nil, nil)
	f.status(redirect, 302)
	f.status(f.call(f.browser, "GET", redirect.header.Get("Location"), nil, nil), 200)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := managementcli.Run(ctx, []string{"--session", file, "request", "GET", "/v1/organizations/" + f.member.OrganizationID}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal("versioned private API through the signed-in CLI", err)
	}
	create := func(org string) error {
		return managementcli.Run(ctx, []string{"--session", file, "member", "create", "--organization", org, "--name", "CLI creation"}, nil, io.Discard, io.Discard)
	}
	if err := create(f.member.OrganizationID); err != nil {
		t.Fatal(err)
	}
	if err := create(f.otherMember.OrganizationID); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatal("foreign organization", err)
	}
	if err := f.store.SetAdministrator(ctx, op, f.member.OrganizationID, f.member.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := create(f.member.OrganizationID); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatal("revoked role", err)
	}
	consoleJSON(t, f, console, "POST", base, csrf, `{"displayName":"Denied"}`, 401)
	var count int
	err = f.store.Database().QueryRow(ctx, "SELECT count(*) FROM management_events WHERE actor=$1 AND organization_id=$2 AND action='member.create'", f.member.ID, f.member.OrganizationID).Scan(&count)
	if err != nil || count != 2 {
		t.Fatal("expected exactly two changes by this Member", count, err)
	}
}
