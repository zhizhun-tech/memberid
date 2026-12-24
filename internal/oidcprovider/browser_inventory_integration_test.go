//go:build integration

package oidcprovider

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (f *fixture) inventoryRequest(client *http.Client) *http.Request {
	r := httptest.NewRequest("GET", f.server.URL+"/login", nil)
	for _, c := range client.Jar.Cookies(r.URL) {
		r.AddCookie(c)
	}
	return r
}

func (f *fixture) checkInventory(r *http.Request, want int) []browserSignIn {
	f.t.Helper()
	sessions, err := f.service.browserSignIns(r)
	if err != nil || len(sessions) != want {
		f.t.Fatalf("got %d sign-ins, want %d: %v", len(sessions), want, err)
	}
	return sessions
}

func TestBrowserInventorySize(t *testing.T) {
	f := newFixture(t)
	operator := identity.OperatorPrincipal()
	var initial int
	var original *http.Request
	for i := 1; i <= 13; i++ {
		username := fmt.Sprintf("browser%d", i)
		m, err := f.store.CreateMember(t.Context(), operator, f.member.OrganizationID, username)
		if err != nil {
			t.Fatal(err)
		}
		password, err := f.store.SetMemberPassword(t.Context(), operator, m.OrganizationID, m.ID, username)
		if err != nil {
			t.Fatal(err)
		}
		page, _ := f.loginPage(exampleClientID, "openid")
		if strings.Contains(page.body, "Add account") {
			page = f.submit(page.body, "cancel", nil)
			f.status(page, 200)
		}
		login := f.submit(page.body, "password", url.Values{"username": {username}, "password": {password}})
		f.status(login, 200)
		r := f.inventoryRequest(f.browser)
		f.checkInventory(r, i)
		if i == 1 {
			initial = len(r.Header.Get("Cookie"))
			original = r
		}
		if n := len(r.Header.Get("Cookie")); n != initial {
			t.Fatalf("cookie bytes grew from %d to %d", initial, n)
		}
	}
	r := f.inventoryRequest(f.browser)
	list := f.openDirectLogin("/login")
	if strings.Count(list.body, `<section class="sign-in">`) != 13 || !strings.Contains(list.body, `id="more-accounts"`) {
		t.Fatal("missing the complete account list or progressive navigation")
	}
	f.status(f.submit(list.body, "choose-sign-in", f.accountChoice(list, "browser13", "Password verified")), 303)
	if active, ok := f.service.activeMember(f.inventoryRequest(f.browser)); !ok || active.DisplayName != "browser13" {
		t.Fatal("the thirteenth Member could not be selected")
	}
	f.checkInventory(original, 1)
	proof := f.service.browserProof(r)
	if len(proof.inventories) != 1 {
		t.Fatal("missing compact inventory")
	}
	var hash string
	for hash = range proof.inventories {
	}
	// Exercise listing separately from password hashing and login-start limits.
	_, err := f.store.Database().Exec(t.Context(), `WITH sample AS (
 SELECT verification,expires_at FROM authentication_sessions LIMIT 1
 ), extra AS (
 INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
 SELECT gen_random_uuid(),gen_random_uuid()::text,verification,expires_at,'infinity'
 FROM sample CROSS JOIN generate_series(1,243) RETURNING id,expires_at)
 INSERT INTO browser_sign_ins SELECT $1,id,expires_at FROM extra`, hash)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	f.checkInventory(r, 256)
	t.Logf("Cookie header value at 1, 13 and 256 sign-ins: %d bytes. Listed 256 live sessions in %s", initial, time.Since(start))
}

func TestBrowserInventoryTransition(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	r := f.inventoryRequest(f.browser)
	s := f.checkInventory(r, 1)[0]
	service := f.service
	db := f.store.Database()
	add := func(expiry time.Time) string {
		secret := config.RandomSecret()
		_, err := db.Exec(t.Context(), `INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
 SELECT gen_random_uuid(),$1,verification,$2,'infinity' FROM authentication_sessions WHERE id=$3`, config.SecretHash(secret), expiry, identity.ParseRuntimeUUID(s.id))
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	earlier := service.now().Add(time.Hour).Truncate(time.Microsecond)
	live := add(earlier)
	expired := add(service.now().Add(-time.Hour))
	add(earlier) // An unpresented live session must stay outside this browser.
	for _, secret := range []string{live, expired} {
		r.AddCookie(&http.Cookie{Name: service.cookieName(signInSlot(secret)), Value: secret})
	}
	f.checkInventory(r, 2)
	// Simulate a committed transition whose HTTP response never arrived.
	next, err := service.issueInventory(r, db, service.browserProof(r), "", false)
	if err != nil {
		t.Fatal(err)
	}
	f.checkInventory(r, 2)
	merged := httptest.NewRequest("GET", r.URL.String(), nil)
	merged.AddCookie(&http.Cookie{Name: service.cookieName(inventorySlot(next.secret)), Value: next.secret})
	for _, entry := range f.checkInventory(merged, 2) {
		if entry.id != s.id && !entry.expires.Equal(earlier) {
			t.Fatal("migration changed the earlier deadline")
		}
	}
	if _, err := db.Exec(t.Context(), "UPDATE authentication_sessions SET revoked_at=now() WHERE secret_hash=$1", config.SecretHash(live)); err != nil {
		t.Fatal(err)
	}
	f.checkInventory(merged, 1)
}

func TestBrowserInventoryParallelLogins(t *testing.T) {
	f := newFixture(t)
	initial, _ := f.loginPage(exampleClientID, "openid")
	f.verifyPhone(initial)
	first, v1 := f.loginPage(exampleClientID, "openid")
	second, v2 := f.loginPage(exampleClientID, "openid")
	one := f.submit(first.body, "cancel", nil)
	two := f.submit(second.body, "cancel", nil)
	before := f.inventoryRequest(f.browser)
	clone := browserClient()
	clone.Jar.SetCookies(before.URL, before.Cookies())
	password, err := f.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, "parallel")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"username": {"parallel"}, "password": {password}}
	a := f.submit(one.body, "password", form)
	f.status(a, 200)
	f.browser = clone
	b := f.submit(two.body, "password", form)
	f.status(b, 200)
	// The first response arrives last. Both used the original cookies.
	clone.Jar.SetCookies(before.URL, (&http.Response{Header: a.header}).Cookies())
	f.checkInventory(before, 1)
	f.checkInventory(f.inventoryRequest(clone), 3)
	f.status(f.call(clone, "GET", "/login", nil, nil), 200)
	compact := f.inventoryRequest(clone)
	f.checkInventory(compact, 3)
	if len(f.service.browserProof(compact).slots) != 1 {
		t.Fatal("parallel snapshots did not consolidate")
	}
	list := f.openDirectLogin("/login")
	if strings.Count(list.body, "Password verified") != 1 || len(accountHeadings(list, f.member.DisplayName, "Example Team")) != 1 || strings.Count(list.body, " · Active") != 1 {
		t.Fatal("repeated verification duplicated the active account or method")
	}
	f.status(f.exchange(exampleClientID, f.complete(b, f.member.ID), v2), 200)
	f.status(f.exchange(exampleClientID, f.complete(a, f.member.ID), v1), 200)
}
