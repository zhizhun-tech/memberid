//go:build integration

package oidcprovider

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"github.com/zhizhun-tech/memberid/internal/managementcli/workstation"
)

func TestWorkstationManagement(t *testing.T) {
	f, management := newServiceFixture(t, false, identity.Initialize, true)
	f.server.Close()
	f.server = httptest.NewUnstartedServer(nil)
	installation := *f.service.configuration
	installation.Issuer = "https://" + f.server.Listener.Addr().String()
	installation.IssuerValidation.AllowLoopbackHTTP = false
	service, err := New(&installation, f.service.store, f.service.phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.service = service
	command, clientID := signInWorkstation(t, f, management, true)
	invoke := func(exit int, args ...string) map[string]any {
		t.Helper()
		return command(exit, "", args...)
	}
	if items := invoke(0, "accounts")["items"].([]any); len(items) != 1 || items[0].(map[string]any)["memberId"] != f.member.ID {
		t.Fatal("verified sign-in missing from local accounts")
	}
	me := invoke(0, "me")["result"].(map[string]any)
	if me["platform"] != false || me["memberId"] != f.member.ID {
		t.Fatal("wrong management actor")
	}
	if items := invoke(0, "identities")["items"].([]any); len(items) != 1 {
		t.Fatal("unexpected administrator choices")
	}
	created := invoke(0, "member", "create", "--organization", f.member.OrganizationID, "--name", "Workstation creation")
	if created["status"] != float64(201) {
		t.Fatal("missing create status")
	}
	id := created["result"].(map[string]any)["id"].(string)
	events, err := f.store.ManagementEvents(t.Context(), f.member.OrganizationID, id, 0)
	if err != nil || len(events) != 1 || events[0].Actor != f.member.ID || events[0].Snapshot.CallingClientID != clientID || events[0].Snapshot.RequestID != created["requestId"] {
		t.Fatal("missing Member, client or request attribution", err)
	}
	invoke(0, "request", "GET", "/api/v1/organizations/"+f.member.OrganizationID+"/members/"+id)
	invoke(4, "member", "create", "--organization", f.otherMember.OrganizationID, "--name", "Not permitted")
	invoke(4, "request", "GET", "/api/v1/organizations/"+f.otherMember.OrganizationID+"/members")
	invoke(0, "logout")
	invoke(1, "me")
}

func signInWorkstation(t *testing.T, f *fixture, management *identity.Store, alterNonce bool) (func(int, string, ...string) map[string]any, string) {
	t.Helper()
	ctx, op := t.Context(), identity.OperatorPrincipal()
	if err := f.store.SetAdministrator(ctx, op, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	// Start only the two HTTPS endpoints that a workstation is allowed to see.
	installation := f.service.configuration
	f.server.Config.Handler = f.service
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	f.browser.Transport = f.server.Client().Transport
	api := httptest.NewTLSServer(managementapi.BearerHandler(identity.NewManagementService(management, nil, nil, 0), installation, ManagementTokenVerifier(installation, management)))
	t.Cleanup(api.Close)
	return loginWorkstation(t, f, api, alterNonce)
}

func loginWorkstation(t *testing.T, f *fixture, api *httptest.Server, alterNonce bool) (func(int, string, ...string) map[string]any, string) {
	t.Helper()
	ctx := t.Context()
	installation := f.service.configuration
	reg, err := f.store.CreateOIDCClient(ctx, identity.OperatorPrincipal(), identity.OIDCClientRegistration{OwnerOrganizationID: f.store.SystemOrganizationID(), System: true, Client: identity.OIDCClient{
		SubjectKind: "member", ManagementAccess: true, ManagementCLI: true, RedirectURIs: []string{identity.ManagementCLIRedirect},
	}}, identity.OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	roots.AddCert(api.Certificate())
	cli := workstation.CLI{Terminal: reg.ClientID, ProfileDir: filepath.Join(t.TempDir(), "sessions"), RootCAs: roots}
	checkReplacement := alterNonce
	var otherPassword, otherID string
	cli.OpenBrowser = func(address string) error {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		redirect, err := url.Parse(q.Get("redirect_uri"))
		if err != nil || redirect.Hostname() != "127.0.0.1" || redirect.Port() == "" || redirect.Path != "/memberid/callback" ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" || q.Get("state") == "" ||
			q.Get("prompt") != "login" || q.Get("client_id") != reg.ClientID || q.Get("resource") != installation.Issuer+"/management" {
			t.Fatal("wrong public authorization request")
		}
		if alterNonce {
			q.Set("nonce", "a-different-transaction")
			u.RawQuery = q.Encode()
		}
		auth := f.call(f.browser, "GET", u.String(), nil, nil)
		f.status(auth, 302)
		page := f.call(f.browser, "GET", auth.header.Get("Location"), nil, nil)
		id := f.member.ID
		if otherPassword != "" {
			id = otherID
			page = f.submit(page.body, "password", url.Values{"username": {"alternate@" + f.member.OrganizationID}, "password": {otherPassword}})
		} else {
			page = f.verifyPhone(f.selectOrganization(page, f.member.OrganizationID))
		}
		accept := page
		if page.status == 200 {
			accept = f.submit(page.body, "continue", url.Values{"member": {id}, "consent": {"yes"}})
		}
		f.status(accept, 303)
		redirectBack := f.call(f.browser, "GET", accept.header.Get("Location"), nil, nil)
		f.status(redirectBack, 302)
		f.status(f.call(f.browser, "GET", redirectBack.header.Get("Location"), nil, nil), 200)
		return nil
	}
	invoke := func(want int, input string, args ...string) map[string]any {
		t.Helper()
		var output, diagnostic bytes.Buffer
		status := cli.Run(ctx, args, strings.NewReader(input), &output, &diagnostic)
		if status != want {
			t.Fatalf("%s exit %d, want %d: %s", args[0], status, want, diagnostic.String())
		}
		if want != 0 {
			output = diagnostic
		}
		var result map[string]any
		if err := json.Unmarshal(output.Bytes(), &result); err != nil {
			t.Fatal("expected JSON", err)
		}
		return result
	}
	login := []string{"login", "--alias", "work", "--fresh", "--issuer", installation.Issuer, "--api", api.URL, "--client-id", reg.ClientID}
	if alterNonce {
		if failure := invoke(1, "", login...); failure["error"] != "could not verify the sign-in response" {
			t.Fatal("expected a signed response from the wrong transaction")
		}
		if items := invoke(0, "", "accounts")["items"].([]any); len(items) != 0 {
			t.Fatal("stored a session despite nonce mismatch")
		}
		eventSQL(t, f, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
		f.browser = browserClient()
		f.browser.Transport = f.server.Client().Transport
		alterNonce = false
	}
	signed := invoke(0, "", login...)
	if signed["memberId"] != f.member.ID || signed["clientId"] != reg.ClientID || signed["accessToken"] != nil {
		t.Fatal("incorrect workstation identity")
	}
	if checkReplacement {
		op := identity.OperatorPrincipal()
		other, err := f.store.CreateMember(ctx, op, f.member.OrganizationID, "Alternate administrator")
		if err != nil {
			t.Fatal(err)
		}
		otherID = other.ID
		otherPassword, err = f.store.SetMemberPassword(ctx, op, other.OrganizationID, other.ID, "alternate")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.SetAdministrator(ctx, op, other.OrganizationID, other.ID, true); err != nil {
			t.Fatal(err)
		}
		f.browser = browserClient()
		f.browser.Transport = f.server.Client().Transport
		if failed := invoke(1, "", "login", "--fresh"); !strings.Contains(failed["error"].(string), "different Member") {
			t.Fatal("accepted another Member during fresh login")
		}
		if me := invoke(0, "", "me")["result"].(map[string]any); me["memberId"] != f.member.ID {
			t.Fatal("lost the original account")
		}
		otherPassword = ""
		eventSQL(t, f, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
		f.browser = browserClient()
		f.browser.Transport = f.server.Client().Transport
		if again := invoke(0, "", "login", "--fresh"); again["memberId"] != f.member.ID || again["alias"] != "work" {
			t.Fatal("could not reauthorize the saved account")
		}
	}
	return invoke, reg.ClientID
}
