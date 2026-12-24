package workstation

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

type catalog struct {
	active   string             // Resolved for this terminal only.
	Accounts map[string]session `json:"accounts"`
}

var (
	errCollision = errors.New("alias belongs to another Member or installation, check memberid accounts and choose a different alias")
	errChanged   = errors.New("local authorization changed during login, check memberid accounts and sign in again")
	errStore     = errors.New("could not update private CLI accounts")
)

func readPrivate(path string, dest any) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !private(info) {
		return errProfile
	}
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, dest) != nil {
		return errSession
	}
	return nil
}

func replacePrivate(path string, value any) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".accounts-*")
	if err != nil {
		return errStore
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(value)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return errStore
	}
	if os.Rename(f.Name(), path) != nil {
		return errStore
	}
	return nil
}

// Commit all legacy files together before removing any. After interruption
// the same files can be recognized and cleanup resumed before the next edit.
func openCatalog(root, path string) (catalog, error) {
	var book catalog
	if err := readPrivate(path, &book); errors.Is(err, os.ErrNotExist) {
		book.Accounts = make(map[string]session)
	} else if err != nil {
		return catalog{}, errSession
	}
	if book.Accounts == nil {
		return catalog{}, errSession
	}
	upgrade := false
	for name, s := range book.Accounts {
		if s.LocalID == "" {
			s.LocalID = uuid.NewString()
			book.Accounts[name] = s
			upgrade = true
		}
		if !profileName.MatchString(name) || !validID(s.LocalID) || !s.valid() {
			return catalog{}, errSession
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return catalog{}, errProfile
	}
	var imported []string
	for _, entry := range entries {
		base, ok := strings.CutPrefix(entry.Name(), "profile-")
		name, jsonFile := strings.CutSuffix(base, ".json")
		if !ok || !jsonFile || !profileName.MatchString(name) {
			continue
		}
		file := filepath.Join(root, entry.Name())
		var s session
		if readPrivate(file, &s) != nil || !s.valid() {
			return catalog{}, errors.New("check private legacy CLI profile " + name + " before importing accounts")
		}
		if old, exists := book.Accounts[name]; exists {
			s.LocalID = old.LocalID
			if old != s {
				return catalog{}, errCollision
			}
		} else {
			s.LocalID = uuid.NewString()
		}
		book.Accounts[name] = s
		imported = append(imported, file)
	}
	if upgrade || len(imported) > 0 {
		if err := replacePrivate(path, book); err != nil {
			return catalog{}, err
		}
		for _, file := range imported {
			if os.Remove(file) != nil {
				return catalog{}, errStore
			}
		}
	}
	return book, nil
}

// Hold the OS lock only for the local read/modify/replace. A command
// takes a snapshot before it contacts the issuer or management service.
func (cli CLI) withAccounts(write bool, visit func(*catalog) error) error {
	root, err := cli.profileDir()
	if err != nil {
		return err
	}
	lock, err := lockCatalog(filepath.Join(root, "accounts.lock"))
	if err != nil {
		return errStore
	}
	defer lock.Close()
	path := filepath.Join(root, "accounts.json")
	book, err := openCatalog(root, path)
	if err != nil {
		return err
	}
	var terminal string
	if cli.Terminal != "" {
		if !validID(cli.Terminal) {
			return errTerminal
		}
		terminal = filepath.Join(root, "terminal-"+cli.Terminal+".json")
		var id string
		if err := readPrivate(terminal, &id); err == nil {
			for alias, s := range book.Accounts {
				if s.LocalID == id {
					book.active = alias
					break
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return errTerminal
		}
	}
	previous := book.active
	if err = visit(&book); err != nil {
		return err
	}
	if write {
		if err = replacePrivate(path, book); err != nil {
			return err
		}
	}
	if book.active != previous {
		return replacePrivate(terminal, book.Accounts[book.active].LocalID)
	}
	return nil
}

func (cli CLI) accounts() (catalog, error) {
	var result catalog
	err := cli.withAccounts(false, func(book *catalog) error { result = *book; return nil })
	return result, err
}

func (cli CLI) update(change func(*catalog) error) error { return cli.withAccounts(true, change) }

// Keep an existing name for the same verified binding. Legacy aliases
// and separately registered clients retain their own authorizations.
func (book catalog) resolve(name string, s session) (string, error) {
	if old, ok := book.Accounts[name]; ok {
		if !old.sameBinding(s) {
			return "", errCollision
		}
		return name, nil
	}
	for _, alias := range slices.Sorted(maps.Keys(book.Accounts)) {
		old := book.Accounts[alias]
		if old.sameAccount(s) && old.OrganizationID != s.OrganizationID {
			return "", errCollision
		}
		if old.sameBinding(s) {
			return alias, nil
		}
	}
	return name, nil
}

func (cli CLI) remember(before catalog, name string, s session) (string, error) {
	alias, err := before.resolve(name, s)
	if err != nil {
		return "", err
	}
	err = cli.update(func(book *catalog) error {
		current, err := book.resolve(name, s)
		if err != nil {
			return err
		}
		if current != alias || book.Accounts[alias] != before.Accounts[alias] {
			return errChanged
		}
		s.LocalID = book.Accounts[alias].LocalID
		if s.LocalID == "" {
			s.LocalID = uuid.NewString()
		}
		book.Accounts[alias] = s
		if cli.Terminal != "" && before.active == "" && book.active == "" {
			book.active = alias
		}
		return nil
	})
	return alias, err
}

type authorization struct {
	Active    bool      `json:"active"`
	Alias     string    `json:"alias"`
	API       string    `json:"api"`
	ClientID  string    `json:"clientId"`
	ExpiresAt time.Time `json:"expiresAt"`
	Status    string    `json:"status"`
}

type account struct {
	Active         bool            `json:"active"`
	Issuer         string          `json:"issuer"`
	MemberID       string          `json:"memberId"`
	OrganizationID string          `json:"organizationId"`
	Authorizations []authorization `json:"authorizations"`
}

func (book catalog) list() []account {
	items := []account{}
	type key struct{ issuer, subject string }
	index := make(map[key]int)
	now := time.Now()
	for _, name := range slices.Sorted(maps.Keys(book.Accounts)) {
		s := book.Accounts[name]
		k := key{s.Issuer, s.MemberID}
		i, ok := index[k]
		if !ok {
			i = len(items)
			index[k] = i
			items = append(items, account{Issuer: s.Issuer, MemberID: s.MemberID, OrganizationID: s.OrganizationID})
		}
		status := "unexpired"
		if !s.ExpiresAt.After(now) {
			status = "expired"
		}
		active := name == book.active
		items[i].Active = items[i].Active || active
		items[i].Authorizations = append(items[i].Authorizations, authorization{active, name, s.API, s.ClientID, s.ExpiresAt, status})
	}
	return items
}
