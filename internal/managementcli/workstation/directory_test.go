package workstation

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDirectoryCommands(t *testing.T) {
	const list = "/api/v1/organizations/" + org + "/directory-grants"
	const item = list + "/" + client
	const target = " --organization " + org + " --client " + client
	const decide = "resolve --revision 2 --decision "
	const decisions = "POST " + item + "/migration-decisions"
	for _, tc := range []struct{ args, request, body string }{
		{"list --after " + member + " --limit 3 --status pendingReview --permission groupDirectoryRead",
			"GET " + list + "?after=" + member + "&clientId=" + client + "&limit=3&permission=groupDirectoryRead&status=pendingReview", ""},
		{"inspect", "GET " + item, ""},
		{"replace --revision 0 --member-access lookup --group-read=true --group-selection-revision 8 --activation-id " + member,
			"PUT " + item, `{"expectedRevision":0,"memberAccess":"lookup","groupDirectoryRead":true,"expectedGroupSelectionRevision":8,"expectedActivationId":"` + member + `"}`},
		{"replace --revision 4 --member-access none --group-read=false --enrollment-read=false",
			"PUT " + item, `{"expectedRevision":4,"memberAccess":"none","groupDirectoryRead":false,"enrollmentRead":false}`},
		{decide + "enroll --member-access lookup --sign-in-policy block", decisions,
			`{"expectedRevision":2,"decision":"enroll","signInPolicy":"block","memberAccess":"lookup"}`},
		{decide + "grant --member-access read", decisions, `{"expectedRevision":2,"decision":"grant","memberAccess":"read"}`},
		{decide + "revoke", decisions, `{"expectedRevision":2,"decision":"revoke"}`},
	} {
		t.Run(tc.args, func(t *testing.T) {
			c := workstation(t)
			var calls atomic.Int32
			setup(t, c, "team", time.Now().Add(time.Minute), func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if got := r.Method + " " + r.URL.Path; got != strings.Split(tc.request, "?")[0] {
					t.Errorf("unexpected request %s", got)
				}
				if r.URL.Path == list {
					if "GET "+list+"?"+r.URL.Query().Encode() != tc.request {
						t.Error("wrong filters", r.URL)
					}
					fmt.Fprintf(w, `{"items":[],"nextAfter":%q}`, member)
					return
				}
				if tc.body != "" {
					var got, want map[string]any
					if json.NewDecoder(r.Body).Decode(&got) != nil || json.Unmarshal([]byte(tc.body), &want) != nil || !reflect.DeepEqual(got, want) {
						t.Errorf("got %v, want %v", got, want)
					}
				}
				fmt.Fprint(w, `{"revision":2,"pending":{"decisions":["revoke","grant"],"memberRead":{"reason":"withdrawn"}},"signInPolicy":"allow"}`)
			})
			output := invoke(t, c, 0, "", strings.Fields("--profile team directory "+tc.args+target)...)
			if calls.Load() != 1 || !strings.Contains(output, `"requestId"`) {
				t.Fatal(output)
			}
			if tc.args == "inspect" && (!strings.Contains(output, "withdrawn") || !strings.Contains(output, "preserves the current enrollment") || strings.Contains(output, "Enroll reveals")) {
				t.Fatal("wrong review", output)
			}
		})
	}
}

func TestDirectoryRequiresExplicitChoices(t *testing.T) {
	c := workstation(t)
	var calls atomic.Int32
	setup(t, c, "team", time.Now().Add(time.Minute), func(http.ResponseWriter, *http.Request) { calls.Add(1) })
	for _, args := range []string{
		"list --status all", "list --limit 0", "list --permission invalid", "list --after invalid",
		"replace --member-access none --group-read=false", "replace --revision 0 --group-read=true",
		"replace --revision 1 --member-access read", "replace --revision 1 --member-access read --group-read=true --activation-id invalid",
		"resolve --revision 1", "resolve --decision revoke", "resolve --revision 2 --decision revoke --member-access read",
		"resolve --revision 1 --decision enroll --member-access lookup", "resolve --revision 1 --decision enroll --member-access read --sign-in-policy allow",
		"resolve --revision 1 --decision grant --member-access lookup --sign-in-policy block", "resolve --revision 1 --decision grant",
	} {
		invoke(t, c, 2, "", strings.Fields("--profile team directory "+args+" --organization "+org+" --client "+client)...)
	}
	invoke(t, c, 2, "", "--profile", "team", "directory", "list", "--organization", "invalid")
	invoke(t, c, 2, "", "--profile", "team", "directory", "inspect", "--organization", org)
	if calls.Load() != 0 {
		t.Fatal("an incomplete command reached the API")
	}
}

func TestDirectoryDecisionIsNeverReplayed(t *testing.T) {
	for _, tc := range []struct {
		status, exit int
		message      string
	}{
		{401, 3, "login --fresh"}, {403, 4, "lacks permission"}, {409, 5, "review"}, {0, 6, "no confirmed result"},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			c := workstation(t)
			var submissions atomic.Int32
			setup(t, c, "team", time.Now().Add(time.Minute), func(w http.ResponseWriter, r *http.Request) {
				submissions.Add(1)
				if r.Method != "POST" {
					t.Error("unexpected request", r.Method)
				}
				_, _ = io.Copy(io.Discard, r.Body)
				if tc.status == 0 {
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Content-Type", "application/problem+json")
				code := http.StatusText(tc.status)
				if tc.status == 401 {
					w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", max_age="300"`)
					code = "insufficient_user_authentication"
				}
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"status":%d,"code":%q}`, tc.status, code)
			})
			output := invoke(t, c, tc.exit, "", "--profile", "team", "directory", "resolve", "--organization", org, "--client", client, "--revision", "2", "--decision", "revoke")
			if submissions.Load() != 1 || !strings.Contains(output, tc.message) {
				t.Fatal("unexpected response or replay", output, submissions.Load())
			}
		})
	}
}
