package identity

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const ManagementScope = "memberid.management"
const ManagementResourcePath = "/management"
const ManagementCLIRedirect = "http://127.0.0.1/memberid/callback"

const (
	DefaultGrantIdle   = 7 * 24 * time.Hour
	DefaultGrantMaxAge = 365 * 24 * time.Hour
)

// Zero selects the issuer default. Token lifetimes are capped at issuance.
type OIDCGrantLimits struct {
	GrantIdleMinutes   int `json:"grantIdleMinutes,omitempty"`
	GrantMaxAgeMinutes int `json:"grantMaxAgeMinutes,omitempty"`
}

func (l OIDCGrantLimits) Valid() bool {
	valid := func(minutes int, limit time.Duration) bool {
		return minutes == 0 || minutes >= 6 && minutes <= int(limit/time.Minute)
	}
	return valid(l.GrantIdleMinutes, DefaultGrantIdle) && valid(l.GrantMaxAgeMinutes, DefaultGrantMaxAge)
}

func (l OIDCGrantLimits) GrantIdle() time.Duration {
	if l.GrantIdleMinutes == 0 {
		return DefaultGrantIdle
	}
	return time.Duration(l.GrantIdleMinutes) * time.Minute
}

func (l OIDCGrantLimits) GrantMaxAge() time.Duration {
	if l.GrantMaxAgeMinutes == 0 {
		return DefaultGrantMaxAge
	}
	return time.Duration(l.GrantMaxAgeMinutes) * time.Minute
}

// OIDCClient is the protocol policy and credential verifier for one registered client.
type OIDCClient struct {
	OIDCGrantLimits
	ClientCredentials                bool     `json:"clientCredentials,omitempty"`
	ManagementCLI                    bool     `json:"managementCli,omitempty"`
	ManagementAccess                 bool     `json:"managementAccess,omitempty"`
	ID                               string   `json:"client_id"`
	SecretSHA256                     string   `json:"secret_sha256"`
	RedirectURIs                     []string `json:"redirect_uris"`
	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris,omitempty"`
	BackchannelLogoutURI             string   `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool     `json:"backchannel_logout_session_required,omitempty"`
	AccountReturnURIs                []string `json:"accountReturnUris,omitempty"`
	OrganizationID                   string   `json:"organizationId,omitempty"`
	SubjectKind                      string   `json:"subjectKind"`
	EvidenceScope                    string   `json:"evidenceScope,omitempty"`
	EvidenceAudience                 string   `json:"evidenceAudience,omitempty"`
	Refresh                          bool     `json:"refresh,omitempty"`
	SessionRefresh                   bool     `json:"sessionRefresh,omitempty"`
	Preauthorized                    bool     `json:"preauthorized,omitempty"`
}

var legacyClientID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// CanRenew identifies interactive confidential Member clients from trusted
// registration data. The token endpoint must also authenticate the caller.
func (client OIDCClient) CanRenew() bool {
	return !client.ManagementCLI && client.SubjectKind == "member" &&
		len(client.RedirectURIs) > 0 && validOIDCSecretHash(client.SecretSHA256)
}

func validOIDCClientID(id string) bool { return ValidID(id, ApplicationKind) }

var evidenceScope = regexp.MustCompile(`^[a-z][a-z0-9.:_-]{0,127}$`)

type OIDCURLPolicy struct {
	Issuer                        string `json:"-"`
	AllowLoopbackHTTPRegistration bool   `json:"allowLoopbackHttpRegistration"`
	AllowLoopbackHTTPForOtherURLs bool   `json:"allowLoopbackHttpForOtherUrls"`
}

func ValidateOIDCClients(clients []OIDCClient, policy OIDCURLPolicy) error {
	return validateClients(clients, policy, nil, false)
}

// ValidateLegacyOIDCClients checks the source configuration during an explicit upgrade.
func ValidateLegacyOIDCClients(clients []OIDCClient, allowLoopback bool) error {
	var conflicts []string
	for _, client := range clients {
		if client.EvidenceScope == "groups" {
			conflicts = append(conflicts, client.ID)
		}
	}
	if err := groupScopeConflict(conflicts); err != nil {
		return err
	}
	return validateClients(clients, OIDCURLPolicy{AllowLoopbackHTTPForOtherURLs: allowLoopback}, nil, true)
}

func validateClients(clients []OIDCClient, policy OIDCURLPolicy, registeredRedirects []string, legacy bool) error {
	seen := map[string]bool{}
	for _, client := range clients {
		validID := validOIDCClientID(client.ID)
		if legacy {
			validID = legacyClientID.MatchString(client.ID)
		}
		if !validID || seen[client.ID] || !client.ManagementCLI && !validOIDCSecretHash(client.SecretSHA256) {
			return errors.New("invalid or repeated client identifier or credential verifier")
		}
		seen[client.ID] = true
		if !client.OIDCGrantLimits.Valid() || (legacy || len(client.RedirectURIs) == 0) && client.OIDCGrantLimits != (OIDCGrantLimits{}) {
			return errors.New("invalid OIDC grant limits for this registration")
		}
		if !legacy && (client.Refresh || client.SessionRefresh) && !client.CanRenew() {
			return errors.New("renewal requires an interactive confidential Member client")
		}
		if client.SessionRefresh && (legacy || client.Refresh) {
			return errors.New("session refresh requires a confidential Member web client without offline access")
		}
		if client.BackchannelLogoutURI != "" {
			if legacy || client.ManagementCLI || len(client.RedirectURIs) == 0 || !ValidBackchannelLogoutURI(client.BackchannelLogoutURI) {
				return errors.New("back-channel logout requires an interactive client and a public HTTPS destination")
			}
		} else if client.BackchannelLogoutSessionRequired {
			return errors.New("back-channel logout session requirement needs a destination")
		}
		if client.ManagementCLI && (legacy || !client.ManagementAccess || client.SubjectKind != "member" || client.SecretSHA256 != "" ||
			len(client.RedirectURIs) != 1 || client.RedirectURIs[0] != ManagementCLIRedirect || client.Refresh || client.Preauthorized ||
			client.EvidenceScope != "" || len(client.PostLogoutRedirectURIs)+len(client.AccountReturnURIs) != 0) {
			return errors.New("management CLI requires a public PKCE client with the dedicated loopback callback")
		}
		if client.SubjectKind != "member" && client.SubjectKind != "factor" {
			return errors.New("client subjectKind must be member or factor")
		}
		if org := client.OrganizationID; org != "" {
			if legacy && org != "org_system" && !validV1ID(org, OrganizationKind) || !legacy && !ValidID(org, OrganizationKind) {
				return errors.New("invalid client organization restriction")
			}
		}
		if client.ClientCredentials && (client.ManagementAccess || client.ManagementCLI || client.SubjectKind != "member" || legacy || len(client.RedirectURIs) == 0 && (client.Refresh || client.Preauthorized || client.EvidenceScope != "" || len(client.AccountReturnURIs)+len(client.PostLogoutRedirectURIs) != 0)) {
			return errors.New("invalid client credentials registration")
		}
		if len(client.RedirectURIs) == 0 && !client.ClientCredentials {
			return errors.New("client requires an exact redirect URI")
		}
		for index, list := range [][]string{client.RedirectURIs, client.PostLogoutRedirectURIs, client.AccountReturnURIs} {
			locations := map[string]bool{}
			for _, location := range list {
				if locations[location] {
					return errors.New("client return locations must be distinct")
				}
				locations[location] = true
				if index == 0 && !legacy {
					if !client.ManagementCLI && !slices.Contains(registeredRedirects, location) && !validLoginRedirect(location, policy.AllowLoopbackHTTPRegistration) {
						return errors.New("invalid login redirect URI for this registration")
					}
				} else if _, err := ParseExactURL(location, policy.AllowLoopbackHTTPForOtherURLs); err != nil {
					return err
				}
			}
		}
		if (client.EvidenceScope == "") != (client.EvidenceAudience == "") {
			return errors.New("evidence scope and audience must be configured together")
		}
		if client.EvidenceScope != "" {
			if !evidenceScope.MatchString(client.EvidenceScope) || strings.Contains(" openid profile email phone groups address offline_access organization.read memberid.organization ", " "+client.EvidenceScope+" ") {
				return errors.New("evidence scope must be a distinct custom scope")
			}
			audience, err := ParseExactURL(client.EvidenceAudience, policy.AllowLoopbackHTTPForOtherURLs)
			if err != nil || audience.RawQuery != "" || audience.ForceQuery || client.EvidenceAudience == policy.Issuer+SCIMResourcePath {
				return errors.New("evidence audience must be an exact resource URL")
			}
		}
		if client.SubjectKind == "factor" && (client.OrganizationID != "" || client.EvidenceScope == "") {
			return errors.New("factor clients require explicit evidence policy and cannot claim organization membership")
		}
	}
	return nil
}

func ParseExactURL(raw string, allowLoopback bool) (*url.URL, error) {
	parsed, err := parseHTTPURL(raw)
	if err != nil {
		return nil, err
	}
	if parsed.Scheme == "http" && !(allowLoopback && parsed.Hostname() == "127.0.0.1") {
		return nil, errors.New("invalid URL")
	}
	return parsed, nil
}

// DNS labels are ASCII. Fold only ASCII case so Unicode lookalikes cannot
// become the special-use localhost suffix.
var localhostName = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[Ll][Oo][Cc][Aa][Ll][Hh][Oo][Ss][Tt]$`)

func validLoginRedirect(raw string, allowLoopbackHTTP bool) bool {
	parsed, err := parseHTTPURL(raw)
	if err != nil {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	if !allowLoopbackHTTP || !strings.HasPrefix(raw, "http://") {
		return false
	}
	host := strings.TrimSuffix(parsed.Host, ":"+parsed.Port())
	if strings.HasSuffix(parsed.Host, ":") {
		return false
	}
	if host == "[::1]" || len(host) <= 253 && localhostName.MatchString(host) {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Is4() && ip.IsLoopback()
}

func parseHTTPURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || strings.ContainsAny(raw, "*#\\\r\n\t ") || parsed.Opaque != "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, errors.New("invalid URL")
	}
	if parsed.Port() != "" {
		var port int
		if _, err := fmt.Sscanf(parsed.Port(), "%d", &port); err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid URL port")
		}
	}
	return parsed, nil
}

// Destination registration is deliberately stricter than browser redirects.
// The transport also checks the actual address on every connection.
var logoutHostname = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$`)

func ValidBackchannelLogoutURI(raw string) bool {
	u, err := ParseExactURL(raw, false)
	if err != nil || len(raw) > 2048 || strings.HasSuffix(u.Host, ":") || strings.ContainsAny(u.Host, "[]") ||
		len(u.Hostname()) > 253 || !logoutHostname.MatchString(u.Hostname()) || localhostName.MatchString(u.Hostname()) {
		return false
	}
	query, err := url.ParseQuery(u.RawQuery)
	return err == nil && !query.Has("logout_token")
}

func validOIDCSecretHash(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}
