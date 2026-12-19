package oidcprovider

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/contracts"
	"github.com/zhizhun-tech/memberid/internal/contracts/contracttest"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestSCIMContract(t *testing.T) {
	mux := new(contracttest.Mux)
	s := &Service{configuration: &config.Loaded{Installation: config.Installation{Issuer: "https://id.example.test"}}}
	s.registerSCIM(mux)
	if err := mux.Check(t.Context(), contracts.SCIM); err != nil {
		t.Fatal(err)
	}
	if err := s.initSCIM(); err != nil {
		t.Fatal(err)
	}
	for _, request := range []string{"GET /", "GET /Users", "POST /Users", "POST /Bulk", "GET /docs/", "GET /Unsupported", "DELETE /Users/id", "GET /Users//id", "POST /.search", "GET /ServiceProviderConfig"} {
		method, path, _ := strings.Cut(request, " ")
		r := httptest.NewRequest(method, "https://id.example.test/scim/v2"+path, nil)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		want := 404
		if path == "/ServiceProviderConfig" || method == "GET" && path == "/Users" {
			want = 401
		}
		if w.Code != want || w.Header().Get("Content-Type") != scimMediaType || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" {
			t.Fatal(request, w.Code, w.Header())
		}
	}
}

func TestSCIMSearchRequest(t *testing.T) {
	const schema = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]`
	post := httptest.NewRequest("POST", "/scim/v2/Users/.search", nil)
	for _, body := range []string{`{}`, `{"schemas":["other"]}`, schema + `,"count":0,"Count":1}`, schema + `,"filter":null}`, schema + `,"attributes":[null]}`, schema + `,"attributes":["id"],"excludedAttributes":["id"]}`, schema + `,"startIndex":1.5}`, schema + `,"sortBy":"id"}`, schema + `}{}`, schema + `,"count":0`} {
		if _, invalid := parseSCIMQuery(post, []byte(body), true); invalid == nil {
			t.Errorf("accepted %s", body)
		}
	}
	q, invalid := parseSCIMQuery(post, []byte(schema+`,"count":-5,"startIndex":-2,"attributes":["DISPLAYNAME","meta.location"],"filter":"displayName CO \"A\\\"B\""}`), true)
	if invalid != nil || q.start != 1 || q.count != 0 || !q.includes("displayName") || q.includes("username") || !q.includes("meta.location") {
		t.Fatal(q, invalid)
	}
	op, value, invalid := q.userComparison()
	if invalid != nil || op != "co" || value != `A"B` {
		t.Fatal(op, value, invalid)
	}
	for _, filter := range []string{`emails eq "hidden"`, `groups pr`, `active eq true`, `displayName gt "hidden"`, `id sw "hidden"`, `displayName eq "x" or id eq "y"`, `displayName eq "unfinished`, `displayName eq "\u0000"`, `displayName eq "` + strings.Repeat("x", 257) + `"`} {
		q.filter = &filter
		if _, _, err := q.userComparison(); err == nil || err.kind != "invalidFilter" {
			t.Errorf("accepted %s", filter)
		}
	}
}

func TestSCIMLimits(t *testing.T) {
	var l scimLimits
	now := time.Now()
	a := identity.SCIMAccess{OrganizationID: "one", ClientID: "app"}
	for c := range 5 {
		a.ClientID = fmt.Sprint(c)
		for range 60 {
			if l.take(now, a, "listUsers") != 0 {
				t.Fatal("premature throttle")
			}
		}
		a.OrganizationID = "two"
		if l.take(now, a, "searchUsers") != 60 {
			t.Fatal("changed organization or POST bypassed client limit")
		}
		a.OrganizationID = "one"
	}
	a.ClientID = "new"
	if l.take(now.Add(500*time.Millisecond), a, "listUsers") != 60 || l.take(now, a, "getUser") != 0 || l.take(now, a, "listSchemas") != 0 {
		t.Fatal("organization cap or independent budgets")
	}
	if l.take(now.Add(time.Minute), a, "listUsers") != 0 {
		t.Fatal("limit never reset")
	}
}

func TestSCIMErrorPrivacy(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	req := httptest.NewRequest(http.MethodGet, "/scim/v2/Users?filter=private-query", strings.NewReader("private-body"))
	req.Header.Set("Authorization", "Bearer private-token")
	w := httptest.NewRecorder()
	scimRespond(w, req, "listUsers", identity.SCIMAccess{OrganizationID: "selected-org", ClientID: "selected-client"}, map[string]string{"displayName": "private-result"}, errors.New("private-error"))
	if w.Code != 503 || strings.Contains(log.String()+w.Body.String(), "private-") {
		t.Fatal("dependency failure leaked information")
	}
	for _, field := range []string{"listUsers", "selected-org", "selected-client", "503", "time", w.Header().Get("X-Request-ID")} {
		if field == "" || !strings.Contains(log.String(), field) {
			t.Fatalf("missing audit field %q", field)
		}
	}
}
