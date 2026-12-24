package workstation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func writeLegacy(t *testing.T, c CLI, name string, s session) string {
	t.Helper()
	root, err := c.profileDir()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "profile-"+name+".json")
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func localSession() session {
	return session{Issuer: "https://issuer.example.test", API: "https://api.example.test", MemberID: uuid.NewString(), OrganizationID: org, ClientID: client, AccessToken: "synthetic-credential", ExpiresAt: time.Now().UTC().Add(time.Minute)}
}

func localAccounts(t *testing.T, c CLI) []account {
	t.Helper()
	var result struct {
		Items []account `json:"items"`
	}
	if err := json.Unmarshal([]byte(invoke(t, c, 0, "", "accounts")), &result); err != nil {
		t.Fatal(err)
	}
	return result.Items
}

func TestAccountMigration(t *testing.T) {
	c := workstation(t)
	a := localSession()
	file := writeLegacy(t, c, "alice", a)
	duplicate := a
	duplicate.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	duplicate.ClientID = uuid.NewString()
	writeLegacy(t, c, "old", duplicate)
	other := a
	other.Issuer = "https://other.example.test"
	other.API = "https://second.example.test"
	writeLegacy(t, c, "remote", other)

	// Interrupt after the private replacement is visible but before unlink.
	partial := catalog{Accounts: map[string]session{"alice": a}}
	if err := replacePrivate(filepath.Join(c.ProfileDir, "accounts.json"), partial); err != nil {
		t.Fatal(err)
	}
	items := localAccounts(t, c)
	if len(items) != 2 || len(items[0].Authorizations) != 2 || items[0].Authorizations[1].Status != "expired" || items[1].Issuer != other.Issuer {
		t.Fatal("lost or duplicated accounts")
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("legacy credentials left behind")
	}
	book, err := c.accounts()
	for alias, s := range book.Accounts {
		if !validID(s.LocalID) {
			t.Fatal("missing local registration")
		}
		s.LocalID = ""
		book.Accounts[alias] = s
	}
	if err != nil || book.Accounts["old"] != duplicate || book.Accounts["alice"] != a || book.Accounts["remote"] != other {
		t.Fatal("import changed authorization", err)
	}
	invoke(t, c, 1, "", "logout", "alice", "--all")
	invoke(t, c, 0, "", "logout", "old")
	if got := localAccounts(t, c); len(got) != 1 || got[0].Issuer != other.Issuer {
		t.Fatal("wrong logout scope")
	}
	invoke(t, c, 0, "", "logout", "--all")
	if got := localAccounts(t, c); len(got) != 0 {
		t.Fatal("logout all left accounts")
	}
}

func TestAccountAliasAndBinding(t *testing.T) {
	c := workstation(t)
	original := localSession()
	if name, err := c.remember(catalog{}, "alice", original); err != nil || name != "alice" {
		t.Fatal(name, err)
	}
	before, err := c.accounts()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"api", "organization", "client", "member", "issuer"} {
		changed := original
		switch field {
		case "api":
			changed.API = "https://other.example.test"
		case "organization":
			changed.OrganizationID = uuid.NewString()
		case "client":
			changed.ClientID = uuid.NewString()
		case "member":
			changed.MemberID = uuid.NewString()
		case "issuer":
			changed.Issuer = "https://other.example.test"
		}
		if _, err = c.remember(before, "alice", changed); !errors.Is(err, errCollision) {
			t.Fatal("alias accepted a different " + field)
		}
	}
	updated := before.Accounts["alice"]
	updated.AccessToken = "another-credential"
	if name, err := c.remember(before, "new-name", updated); err != nil || name != "alice" {
		t.Fatal(name, err)
	}
	after, err := c.accounts()
	if err != nil || len(after.Accounts) != 1 || after.Accounts["alice"] != updated {
		t.Fatal("duplicate sign-in did not update original")
	}
}

func TestConcurrentAccountEdits(t *testing.T) {
	c := workstation(t)
	old := localSession()
	writeLegacy(t, c, "old", old)
	before, err := c.accounts()
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for i := range 13 {
		group.Go(func() {
			if _, err := c.remember(before, fmt.Sprintf("user%d", i), localSession()); err != nil {
				t.Error(err)
			}
		})
	}
	invoke(t, c, 0, "", "logout", "old")
	group.Wait()
	items := localAccounts(t, c)
	if len(items) != 13 {
		t.Fatal("lost concurrent account changes", len(items))
	}
	for _, a := range items {
		if a.MemberID == old.MemberID {
			t.Fatal("logout undone")
		}
	}
}
