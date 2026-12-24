package workstation

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"
)

func startTerminal(t *testing.T, c CLI) CLI {
	t.Helper()
	c.Terminal = strings.TrimSpace(invoke(t, c, 0, "", "session", "start"))
	if !validID(c.Terminal) {
		t.Fatal("expected terminal reference")
	}
	return c
}

func activeAlias(t *testing.T, c CLI) string {
	t.Helper()
	active := ""
	for _, item := range localAccounts(t, c) {
		for _, a := range item.Authorizations {
			if a.Active {
				if !item.Active || active != "" {
					t.Fatal("ambiguous active account")
				}
				active = a.Alias
			}
		}
	}
	return active
}

func TestIndependentTerminals(t *testing.T) {
	a := startTerminal(t, workstation(t))
	b := startTerminal(t, a)
	add := func(c CLI, name string) {
		before, err := c.accounts()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.remember(before, name, localSession()); err != nil {
			t.Fatal(err)
		}
	}
	add(a, "one")
	add(a, "two")
	if activeAlias(t, a) != "one" || activeAlias(t, b) != "" {
		t.Fatal("one terminal changed another or adding switched accounts")
	}
	invoke(t, b, 0, "", "switch", "two")
	child := a
	invoke(t, a, 0, "", "switch", "two")
	if activeAlias(t, child) != "two" {
		t.Fatal("child did not follow terminal")
	}
	invoke(t, child, 0, "", "switch", "one")
	if activeAlias(t, b) != "two" || activeAlias(t, a) != "one" {
		t.Fatal("terminal selections not independent")
	}
	invoke(t, b, 0, "", "session", "end")
	if activeAlias(t, b) != "" || activeAlias(t, a) != "one" {
		t.Fatal("wrong selection cleared")
	}
	invoke(t, b, 0, "", "switch", "one")
	invoke(t, b, 0, "", "logout")
	if activeAlias(t, b) != "" || activeAlias(t, a) != "" {
		t.Fatal("logout did not clear both selections")
	}
	add(startTerminal(t, a), "one")
	invoke(t, a, 1, "", "me")
	invoke(t, b, 1, "", "me")
	invoke(t, a, 0, "", "switch", "two")
	invoke(t, b, 0, "", "logout", "--all")
	if activeAlias(t, a) != "" {
		t.Fatal("logout all left an active account")
	}
}

func TestReauthorizeSharedAccount(t *testing.T) {
	a := startTerminal(t, workstation(t))
	b := startTerminal(t, a)
	other := startTerminal(t, a)
	for _, alias := range []string{"one", "two"} {
		before, err := a.accounts()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = a.remember(before, alias, localSession()); err != nil {
			t.Fatal(err)
		}
	}
	invoke(t, b, 0, "", "switch", "one")
	invoke(t, other, 0, "", "switch", "two")
	if err := a.update(func(book *catalog) error {
		s := book.Accounts["one"]
		s.ExpiresAt = time.Now().UTC().Add(-time.Minute)
		book.Accounts["one"] = s
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if message := invoke(t, b, 3, "", "me"); !strings.Contains(message, "memberid login") {
		t.Fatal(message)
	}
	invoke(t, other, 3, "", "switch", "one")
	if activeAlias(t, b) != "one" || activeAlias(t, other) != "two" {
		t.Fatal("expiry switched accounts")
	}
	before, err := a.accounts()
	if err != nil {
		t.Fatal(err)
	}
	refreshed := before.Accounts["one"]
	refreshed.AccessToken = "updated-credential"
	refreshed.ExpiresAt = time.Now().UTC().Add(time.Minute)
	if _, err = a.remember(before, "one", refreshed); err != nil {
		t.Fatal(err)
	}
	late := refreshed
	late.AccessToken = "late-credential"
	if _, err = b.remember(before, "one", late); err != errChanged {
		t.Fatal("late login replaced a newer one", err)
	}
	for _, c := range []CLI{a, b} {
		book, err := c.accounts()
		if err != nil || book.Accounts[book.active] != refreshed {
			t.Fatal("lost shared selection")
		}
	}
	if activeAlias(t, other) != "two" {
		t.Fatal("unrelated selection changed")
	}
	current, err := a.accounts()
	if err != nil {
		t.Fatal(err)
	}
	invoke(t, b, 0, "", "logout", "one")
	if _, err = a.remember(current, "one", late); err != errChanged {
		t.Fatal("callback undid logout", err)
	}
	if activeAlias(t, a) != "" || activeAlias(t, b) != "" || activeAlias(t, other) != "two" {
		t.Fatal("unexpected fallback")
	}
}

func TestNoBusinessOverride(t *testing.T) {
	c := workstation(t)
	setup(t, c, "team", time.Now().Add(time.Minute), func(http.ResponseWriter, *http.Request) { t.Error("unexpected API request") })
	for _, args := range [][]string{{"--profile", "team", "me"}, {"me", "--profile=team"}, {"request", "GET", "/api/v1/me", "--profile", "other"}} {
		if text := invoke(t, c, 2, "", args...); !strings.Contains(text, "memberid switch") {
			t.Fatal(text)
		}
	}
	c.Terminal = ""
	if text := invoke(t, c, 1, "", "me"); !strings.Contains(text, "MEMBERID_SESSION") {
		t.Fatal(text)
	}
	invoke(t, c, 1, "", "switch", "team")
	if activeAlias(t, c) != "" {
		t.Fatal("machine default")
	}
}

func TestStartedCommandKeepsItsActor(t *testing.T) {
	c := workstation(t)
	arrived, finish := make(chan struct{}), make(chan struct{})
	setup(t, c, "one", time.Now().Add(time.Minute), func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-finish
		w.Write([]byte(`{"memberId":"first"}`))
	})
	setup(t, c, "two", time.Now().Add(time.Minute), func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected actor") })
	invoke(t, c, 0, "", "switch", "one")
	var output bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- c.Run(t.Context(), []string{"me"}, strings.NewReader(""), &output, &output) }()
	select {
	case <-arrived:
	case <-done:
		t.Fatal("did not contact the first API")
	case <-time.After(10 * time.Second):
		t.Fatal("management request did not start")
	}
	invoke(t, c, 0, "", "switch", "two")
	close(finish)
	if <-done != 0 || !strings.Contains(output.String(), "first") || activeAlias(t, c) != "two" {
		t.Fatal("changed an in-flight operation")
	}
}
