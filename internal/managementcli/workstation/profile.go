package workstation

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/zhizhun-tech/memberid/internal/managementsdk"
)

type session struct {
	Issuer         string    `json:"issuer"`
	API            string    `json:"api"`
	ClientID       string    `json:"clientId"`
	MemberID       string    `json:"memberId"`
	OrganizationID string    `json:"organizationId"`
	AccessToken    string    `json:"accessToken"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

var (
	profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	errProfile  = errors.New("use a private user profile directory and a valid --profile name")
	errSession  = errors.New("could not load the selected session")
	errExpired  = errors.New("session expired, sign in again and review before resubmitting")
)

func validID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id.Version() == 4 && id.Variant() == uuid.RFC4122 && id.String() == s
}

func origin(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Hostname() != "" && !strings.HasSuffix(u.Host, ":") && raw == "https://"+u.Host
}

// Keep sessions out of the installation directory and roaming Windows profiles.
// The user profile supplies the Windows ACL. Refuse shared Unix permissions.
func (cli CLI) profileFile(name string, create bool) (string, error) {
	if !profileName.MatchString(name) {
		return "", errProfile
	}
	root := cli.ProfileDir
	if root == "" {
		base, err := os.UserConfigDir()
		if runtime.GOOS == "windows" {
			base = os.Getenv("LOCALAPPDATA")
		}
		if err != nil || !filepath.IsAbs(base) {
			return "", errProfile
		}
		root = filepath.Join(base, "memberid", "sessions")
	}
	if create {
		if err := os.MkdirAll(root, 0700); err != nil {
			return "", errProfile
		}
	}
	dir, err := os.Lstat(root)
	if err != nil || !dir.IsDir() || !private(dir) {
		return "", errProfile
	}
	return filepath.Join(root, "profile-"+name+".json"), nil
}

func private(info os.FileInfo) bool {
	return runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0
}

func load(file string) (session, error) {
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || !private(info) || info.Size() > 64<<10 {
		return session{}, errSession
	}
	data, err := os.ReadFile(file)
	var s session
	if err != nil || json.Unmarshal(data, &s) != nil || !origin(s.Issuer) || !origin(s.API) || !validID(s.ClientID) || !validID(s.MemberID) || !validID(s.OrganizationID) || s.AccessToken == "" || s.ExpiresAt.IsZero() {
		return session{}, errSession
	}
	return s, nil
}

func logout(file string) error {
	if _, err := load(file); err != nil {
		return err
	}
	if err := os.Remove(file); err != nil {
		return errSession
	}
	return nil
}

func (s session) save(file string) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errProfile
	}
	err = json.NewEncoder(f).Encode(s)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		_ = os.Remove(file)
		return errors.New("could not save the selected session")
	}
	return nil
}

func (cli CLI) client(s session) (*managementsdk.Client, error) {
	if !s.ExpiresAt.After(time.Now()) {
		return nil, errExpired
	}
	return managementsdk.New(managementsdk.Config{
		Origin: s.API, RootCAs: cli.RootCAs,
		AccessToken: func(context.Context) (string, error) {
			if !s.ExpiresAt.After(time.Now()) {
				return "", errExpired
			}
			return s.AccessToken, nil
		},
	})
}
