package workstation

import (
	"context"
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
	LocalID        string    `json:"localId"`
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
	errProfile  = errors.New("use a private user directory and a valid account alias")
	errSession  = errors.New("could not load the selected session")
	errExpired  = errors.New("authorization expired, run memberid login for the active account or memberid login --alias NAME for another account, then review before resubmitting")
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
func (cli CLI) profileDir() (string, error) {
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
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", errProfile
	}
	dir, err := os.Lstat(root)
	if err != nil || !dir.IsDir() || !private(dir) {
		return "", errProfile
	}
	return root, nil
}

func private(info os.FileInfo) bool {
	return runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0
}

func (s session) valid() bool {
	return origin(s.Issuer) && origin(s.API) && validID(s.ClientID) && validID(s.MemberID) &&
		validID(s.OrganizationID) && s.AccessToken != "" && !s.ExpiresAt.IsZero()
}

func (s session) sameAccount(other session) bool {
	return s.Issuer == other.Issuer && s.MemberID == other.MemberID
}

func (s session) sameBinding(other session) bool {
	return s.sameAccount(other) && s.API == other.API && s.ClientID == other.ClientID && s.OrganizationID == other.OrganizationID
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
