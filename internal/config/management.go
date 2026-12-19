package config

import (
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Management contains only the shared policy, verification bundle reference,
// provider encryption key and allowed upstream authorities for this process.
type Management struct {
	Issuer                           string           `json:"issuer"`
	IssuerValidation                 IssuerValidation `json:"issuerValidation"`
	OIDC                             OIDC             `json:"oidc"`
	AuthenticationEventRetentionDays int              `json:"authenticationEventRetentionDays,omitempty"`
	PublicKeysFile                   string           `json:"publicKeysFile"`
	ProviderKey                      string           `json:"providerKey"`
	Origins                          []string         `json:"origins"`
	DocumentationOrigin              string           `json:"documentationOrigin,omitempty"`
}

// LoadManagement never reads the issuer installation or its secrets file.
func LoadManagement(directory string) (*Loaded, []string, error) {
	var settings Management
	if err := ReadJSON(filepath.Join(directory, "management.json"), &settings); err != nil {
		return nil, nil, err
	}
	shared := Installation{
		Issuer: settings.Issuer, IssuerValidation: settings.IssuerValidation, OIDC: settings.OIDC,
		AuthenticationEventRetentionDays: settings.AuthenticationEventRetentionDays, PublicKeysFile: settings.PublicKeysFile,
	}
	if err := shared.validateShared(); err != nil {
		return nil, nil, err
	}
	if len(settings.Origins) == 0 {
		return nil, nil, errors.New("configure at least one management origin")
	}
	issuer, _ := identity.ParseExactURL(shared.Issuer, shared.IssuerValidation.AllowLoopbackHTTP)
	var hosts []string
	var docsHost string
	for _, origin := range settings.Origins {
		u, err := identity.ParseExactURL(origin, false)
		if err != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || strings.HasSuffix(u.Host, ":") ||
			strings.EqualFold(strings.TrimSuffix(u.Host, ":443"), strings.TrimSuffix(issuer.Host, ":443")) {
			return nil, nil, errors.New("management origins must be exact HTTPS origins separate from the issuer")
		}
		hosts = append(hosts, u.Host)
		if settings.DocumentationOrigin == origin {
			docsHost = u.Host
		}
	}
	if settings.DocumentationOrigin != "" && docsHost == "" {
		return nil, nil, errors.New("documentationOrigin must match a configured management origin")
	}
	key, err := base64.StdEncoding.DecodeString(settings.ProviderKey)
	if err != nil || len(key) != 32 {
		return nil, nil, errors.New("providerKey must encode 32 bytes")
	}
	keys, err := ReadPublicKeys(filepath.Join(directory, shared.PublicKeysFile))
	if err != nil {
		return nil, nil, err
	}
	return &Loaded{Installation: shared, PublicKeys: keys, Secrets: Secrets{ProviderKey: settings.ProviderKey}, ManagementDocsHost: docsHost}, hosts, nil
}
