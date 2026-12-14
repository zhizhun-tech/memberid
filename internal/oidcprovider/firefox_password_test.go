//go:build integration && firefox

package oidcprovider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestFirefoxPasswordManager(t *testing.T) {
	f := newFixture(t)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	var listener net.Listener
	var err error
	for port := 19001; port <= 19009; port++ {
		listener, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	settings := *f.service.configuration
	settings.Issuer = fmt.Sprintf("https://passwords.localhost:%d", listener.Addr().(*net.TCPAddr).Port)
	settings.IssuerValidation.AllowLoopbackHTTP = false
	handler, err := New(&settings, f.store, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	work := os.Getenv("MEMBERID_FIREFOX_DIR")
	server := &http.Server{Handler: handler}
	defer server.Close()
	go func() {
		_ = server.ServeTLS(listener, filepath.Join(work, "issuer.pem"), filepath.Join(work, "issuer.key"))
	}()
	type account struct {
		Organization string `json:"organization"`
		Member       string `json:"member"`
		Password     string `json:"password"`
	}
	password := func(member identity.Member) string {
		t.Helper()
		value, err := f.store.SetMemberPassword(ctx, operator, member.OrganizationID, member.ID, "casey")
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	accounts := map[string]account{}
	for slug, member := range map[string]identity.Member{"north": f.member, "south": f.otherMember} {
		f.seedOrganizationSlug(member.OrganizationID, slug)
		accounts[slug] = account{member.OrganizationID, member.ID, password(member)}
	}
	run := func(stage string) {
		t.Helper()
		data, err := json.Marshal(accounts)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, "python3", os.Getenv("MEMBERID_FIREFOX_SCRIPT"), stage, settings.Issuer, work)
		cmd.Stdin = bytes.NewReader(data)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("Firefox %s: %v", stage, err)
		}
	}
	run("save")
	north := accounts["north"]
	north.Password = password(f.member)
	accounts["north"] = north
	run("rotate")

	if err := f.store.SetAdministrator(ctx, operator, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	page, verifier := f.loginPage(exampleClientID, "openid")
	page = f.verifyPhone(page)
	f.status(f.exchange(exampleClientID, f.complete(page, f.member.ID), verifier), 200)
	var grant string
	if err := f.store.Database().QueryRow(ctx, "SELECT id FROM oidc_grants WHERE data->>'memberId'=$1", f.member.ID).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	management := identity.NewManagementService(f.store, nil, nil, 0)
	if err := management.ChangeMemberLoginName(ctx, identity.ManagementPrincipal(f.member.ID, grant),
		f.member.OrganizationID, f.member.ID, "casey", "renamed"); err != nil {
		t.Fatal(err)
	}
	run("rename")
}
