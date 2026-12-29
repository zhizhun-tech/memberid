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
	for _, request := range []string{"GET /", "GET /Users", "GET /Groups", "POST /Groups", "PATCH /Groups/id", "DELETE /Groups/id", "POST /Users", "POST /Bulk", "GET /docs/", "GET /Unsupported", "DELETE /Users/id", "GET /Users//id", "POST /.search", "GET /ServiceProviderConfig"} {
		method, path, _ := strings.Cut(request, " ")
		r := httptest.NewRequest(method, "https://id.example.test/scim/v2"+path, nil)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		want := 404
		if path == "/ServiceProviderConfig" || method == "GET" && (path == "/Users" || path == "/Groups") {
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
		if _, invalid := parseSCIMQuery(post, []byte(body), scimUserSchema, true); invalid == nil {
			t.Errorf("accepted %s", body)
		}
	}
	q, invalid := parseSCIMQuery(post, []byte(schema+`,"count":-5,"startIndex":-2,"attributes":["DISPLAYNAME","meta.location"],"filter":"displayName CO \"A\\\"B\""}`), scimUserSchema, true)
	if invalid != nil || q.start != 1 || q.count != 0 || !q.includes("displayName") || q.includes("username") || !q.includes("meta.location") {
		t.Fatal(q, invalid)
	}
	filter, invalid := q.comparison()
	if invalid != nil || filter.NameOp != "co" || filter.Name != `A"B` {
		t.Fatal(filter, invalid)
	}
	for _, filter := range []string{`id eq "one" or id eq "two"`, `emails eq "hidden"`, `groups pr`, `active eq true`, `displayName gt "hidden"`, `id sw "hidden"`, `displayName eq "x" or id eq "y"`, `displayName eq "unfinished`, `displayName eq "\u0000"`, `displayName eq "` + strings.Repeat("x", 257) + `"`} {
		q.filter = &filter
		if _, err := q.comparison(); err == nil || err.kind != "invalidFilter" {
			t.Errorf("accepted %s", filter)
		}
	}
}

func TestSCIMGroupFilters(t *testing.T) {
	q := scimQuery{schema: scimGroupSchema}
	for _, bad := range []string{
		`members.value eq "hidden"`, `userName eq "x"`, scimUserSchema + `:id eq "x"`,
		`id co "x"`, `id eq "x" or displayName eq "y"`, `displayName eq "x" or id eq "y"`,
		`id eq "x" and id eq "y"`, `id eq "x" or`, `id eq "x" or id eq "y" extra`, `id eq "x"or id eq "y"`,
	} {
		q.filter = &bad
		if _, err := q.comparison(); err == nil || err.kind != "invalidFilter" {
			t.Errorf("accepted %s", bad)
		}
	}
	name := scimGroupSchema + `:displayName eq "Name or \"Other\""`
	q.filter = &name
	if got, err := q.comparison(); err != nil || got.Name != `Name or "Other"` {
		t.Fatal(got, err)
	}
	var terms []string
	for i := range 100 {
		terms = append(terms, fmt.Sprintf(`id eq "%08d-2222-4222-8222-222222222222"`, i))
	}
	expression := strings.Join(terms, " OR ") + " or " + scimGroupSchema + ":" + terms[0]
	q.filter = &expression
	if got, err := q.comparison(); err != nil || len(got.IDs) != 100 {
		t.Fatal("expected 100 distinct ids", err)
	}
	expression += ` or id eq "99999999-2222-4222-8222-222222222222"`
	if _, err := q.comparison(); err == nil || err.kind != "invalidFilter" {
		t.Fatal("accepted over 100 distinct ids")
	}
}

func TestSCIMLimits(t *testing.T) {
	var l scimLimits
	now := time.Now()
	a := identity.SCIMAccess{OrganizationID: "one", ClientID: "app"}
	for c := range 5 {
		a.ClientID = fmt.Sprint(c)
		for range 60 {
			if l.take(now, a, "listUsers", 1) != 0 {
				t.Fatal("premature throttle")
			}
		}
		a.OrganizationID = "two"
		for _, op := range []string{"searchUsers", "searchDirectoryGroups", "listDirectoryGroups", "listEnrolledOrganizations", "searchEnrolledOrganizations"} {
			if l.take(now, a, op, 1) != 60 {
				t.Fatal("changed organization or POST bypassed client limit", op)
			}
		}
		a.OrganizationID = "one"
	}
	a.ClientID = "new"
	if l.take(now.Add(500*time.Millisecond), a, "listUsers", 1) != 60 || l.take(now, a, "getUser", 1) != 0 || l.take(now, a, "listSchemas", 1) != 0 {
		t.Fatal("organization cap or independent budgets")
	}
	if l.take(now.Add(time.Minute), a, "listUsers", 1) != 0 {
		t.Fatal("limit never reset")
	}
	for range 300 {
		if l.take(now.Add(time.Minute), a, "getDirectoryGroup", 1) != 0 {
			t.Fatal("group lookup counted against another budget")
		}
	}
	if l.take(now.Add(time.Minute), a, "getUser", 1) != 60 || l.take(now.Add(time.Minute), a, "getEnrolledOrganization", 1) != 60 {
		t.Fatal("lookup cap bypassed by switching resource types")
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
