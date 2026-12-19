package workstation

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	org    = "11111111-1111-4111-8111-111111111111"
	member = "22222222-2222-4222-8222-222222222222"
	client = "33333333-3333-4333-8333-333333333333"
)

func workstation(t *testing.T) CLI {
	t.Helper()
	return CLI{Version: "1.2.3", ProfileDir: filepath.Join(t.TempDir(), "profiles"), RootCAs: x509.NewCertPool()}
}
func setup(t *testing.T, c CLI, name string, expiry time.Time, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+name+"-credential" || !validID(r.Header.Get("X-Request-ID")) {
			t.Error("wrong credential or missing request ID")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	c.RootCAs.AddCert(server.Certificate())
	s := session{Issuer: "https://" + name + ".example.test", API: server.URL, MemberID: member, OrganizationID: org, ClientID: client, AccessToken: name + "-credential", ExpiresAt: expiry}
	file, err := c.profileFile(name, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.save(file); err != nil {
		t.Fatal(err)
	}
	if err = s.save(file); err == nil {
		t.Fatal("overwrote a profile")
	}
	return file
}

func invoke(t *testing.T, c CLI, exit int, input string, args ...string) string {
	t.Helper()
	var output, diagnostic bytes.Buffer
	got := c.Run(t.Context(), args, strings.NewReader(input), &output, &diagnostic)
	if got != exit {
		t.Fatalf("%v returned %d, want %d: %s", args, got, exit, diagnostic.String())
	}
	if strings.Contains(output.String()+diagnostic.String(), "-credential") {
		t.Fatal("disclosed a credential")
	}
	if exit == 0 {
		if diagnostic.Len() != 0 {
			t.Fatal(diagnostic.String())
		}
		return output.String()
	}
	if output.Len() != 0 || !json.Valid(diagnostic.Bytes()) {
		t.Fatal("missing or misplaced JSON error")
	}
	return diagnostic.String()
}

func TestProfileIsolationAndExpiry(t *testing.T) {
	c := workstation(t)
	if help := invoke(t, c, 0, "", "--help"); !strings.Contains(help, "login") || strings.Contains(help, "database") {
		t.Fatal("wrong command set")
	}
	invoke(t, c, 2, "", "setup")
	invoke(t, c, 2, "", "request", "GET")
	invoke(t, c, 2, "", "login", "--client-secret", "not-a-credential")
	if !strings.Contains(invoke(t, c, 0, "", "version"), "1.2.3") {
		t.Fatal("wrong version")
	}
	var called atomic.Int32
	read := func(w http.ResponseWriter, r *http.Request) {
		called.Add(1)
		fmt.Fprintf(w, `{"memberId":%q,"organizationId":%q}`, member, org)
	}
	expires := time.Now().Add(time.Minute)
	file := setup(t, c, "first", expires, read)
	setup(t, c, "second", expires, read)
	setup(t, c, "old", time.Now().Add(-time.Minute), read)
	invoke(t, c, 1, "", "me")
	invoke(t, c, 1, "", "me", "--profile", "../first")
	invoke(t, c, 3, "", "me", "--profile", "old")
	invoke(t, c, 0, "", "logout", "--profile", "old")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(file, 0644); err != nil {
			t.Fatal(err)
		}
		invoke(t, c, 1, "", "me", "--profile", "first")
		if err := os.Chmod(file, 0600); err != nil {
			t.Fatal(err)
		}
	}
	invoke(t, c, 0, "", "--profile", "first", "me")
	invoke(t, c, 0, "", "--profile", "first", "logout")
	invoke(t, c, 1, "", "--profile", "first", "me")
	invoke(t, c, 0, "", "--profile", "second", "me")
	if called.Load() != 2 {
		t.Fatal("unexpected network activity")
	}
}

func TestMemberCommands(t *testing.T) {
	c := workstation(t)
	const root = "/api/v1/organizations"
	const members = root + "/" + org + "/members"
	const person = members + "/" + member
	for _, tc := range []struct {
		args, request, body string
	}{
		{"organization create --name Example", "POST " + root, `{"displayName":"Example"}`},
		{"member create --organization " + org + " --name Test", "POST " + members, `{"displayName":"Test"}`},
		{"member block", "PATCH " + person, `{"manualBlocked":true}`},
		{"member unblock", "PATCH " + person, `{"manualBlocked":false}`},
		{"administrator grant", "PUT " + person + "/administrator", `{"enabled":true}`},
		{"administrator revoke", "PUT " + person + "/administrator", `{"enabled":false}`},
	} {
		t.Run(tc.args, func(t *testing.T) {
			args := strings.Fields(tc.args)
			name := args[0] + "-" + args[1]
			confirm := ""
			if len(args) == 2 {
				confirm = "reviewed"
				args = append(args, "--organization", org, "--member", member, "--confirm-impact", confirm)
			}
			setup(t, c, name, time.Now().Add(time.Minute), func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method+" "+r.URL.Path != tc.request || string(body) != tc.body || r.Header.Get("MemberID-Confirm-Impact") != confirm {
					t.Errorf("wrong operation %s %s %s", r.Method, r.URL.Path, body)
				}
				fmt.Fprintln(w, `{"id":"ok"}`)
			})
			invoke(t, c, 0, "", append(args, "--profile", name)...)
		})
	}
}

func TestReviewAndUncertainOutcomes(t *testing.T) {
	for _, test := range []struct {
		status  int
		code    string
		exit    int
		message string
	}{
		{401, "insufficient_user_authentication", 3, "login --fresh"},
		{403, "forbidden", 4, "forbidden"},
		{409, "administrator_impact_required", 5, "confirm-this"},
		{503, "unavailable", 6, "unavailable"},
		{0, "", 6, "no confirmed result"},
	} {
		t.Run(fmt.Sprint(test.status), func(t *testing.T) {
			c := workstation(t)
			var n atomic.Int32
			setup(t, c, "selected", time.Now().Add(time.Minute), func(w http.ResponseWriter, r *http.Request) {
				n.Add(1)
				if test.status == 0 {
					// The peer accepted the body but disconnected before returning a result.
					_, _ = io.Copy(io.Discard, r.Body)
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(test.status)
				fmt.Fprintf(w, `{"status":%d,"code":%q,"impact":{"confirmation":"confirm-this"}}`, test.status, test.code)
			})
			result := invoke(t, c, test.exit, `{"manualBlocked":true}`, "request", "PATCH", "/api/v1/organizations/"+org+"/members/"+member, "--profile", "selected")
			if !strings.Contains(result, test.message) || n.Load() != 1 {
				t.Fatal("unexpected error or automatic replay", result, n.Load())
			}
		})
	}
}

func TestReceiptAndBodylessRequest(t *testing.T) {
	c := workstation(t)
	const receipt = "/api/v1/organizations/" + org + "/members/" + member + "/updates/" + client
	setup(t, c, "signed", time.Now().Add(time.Minute), func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "DELETE" {
			w.WriteHeader(204)
			return
		}
		if r.URL.Path != receipt || r.Header.Get("MemberID-Confirm-Impact") != "reviewed" {
			t.Error("wrong update")
		}
		w.Header().Set("Location", receipt)
		w.WriteHeader(201)
		fmt.Fprint(w, `{"id":"receipt"}`)
	})
	result := invoke(t, c, 0, `{"manualBlocked":true}`, "--profile", "signed", "request", "PUT", receipt, "--confirm-impact", "reviewed")
	if !strings.Contains(result, receipt) || !strings.Contains(result, `"status":201`) || !strings.Contains(result, `"requestId"`) {
		t.Fatal(result)
	}
	result = invoke(t, c, 0, "", "--profile", "signed", "request", "DELETE", "/api/v1/organizations/"+org+"/members/"+member+"/bindings/"+client, "--no-body")
	if !strings.Contains(result, `"status":204`) {
		t.Fatal(result)
	}
}
