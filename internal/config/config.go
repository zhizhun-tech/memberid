package config

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

const MaximumFileSize = 1 << 20

// Installation contains references to protected local files, not database credentials.
type Installation struct {
	DirectoryEvents                  DirectoryEvents          `json:"directoryEvents,omitzero"`
	LoginTimeoutMinutes              LoginTimeoutMinutes      `json:"loginTimeoutMinutes,omitzero"`
	ServiceDocumentation             string                   `json:"serviceDocumentation,omitempty"`
	SCIMDocumentation                bool                     `json:"scimDocumentation,omitempty"`
	Footer                           Footer                   `json:"footer,omitzero"`
	SAML                             *SAML                    `json:"saml,omitempty"`
	AuthenticationEventRetentionDays int                      `json:"authenticationEventRetentionDays,omitempty"`
	PhoneSendLimitsPerHour           identity.PhoneSendLimits `json:"phoneSendLimitsPerHour,omitzero"`
	PhoneTrustedProxyCIDRs           []string                 `json:"phoneTrustedProxyCidrs,omitempty"`
	Issuer                           string                   `json:"issuer"`
	IssuerValidation                 IssuerValidation         `json:"issuerValidation"`
	OIDC                             OIDC                     `json:"oidc"`
	SigningKeyFile                   string                   `json:"signingKeyFile"`
	PublicKeysFile                   string                   `json:"publicKeysFile"`
	SecretsFile                      string                   `json:"secretsFile"`
	ClientsFile                      string                   `json:"clientsFile,omitempty"`
}

type DirectoryEvents struct {
	Delivery string `json:"delivery,omitempty"`
}

func (d DirectoryEvents) Webhook() bool { return d.Delivery == "webhook" }

type IssuerValidation struct {
	AllowLoopbackHTTP bool `json:"allowLoopbackHttp"`
}

type OIDC struct {
	LoginRedirectURIs struct {
		AllowLoopbackHTTPRegistration bool `json:"allowLoopbackHttpRegistration"`
	} `json:"loginRedirectUris"`
}

func (installation Installation) OIDCURLPolicy() identity.OIDCURLPolicy {
	return identity.OIDCURLPolicy{
		Issuer:                        installation.Issuer,
		AllowLoopbackHTTPRegistration: installation.OIDC.LoginRedirectURIs.AllowLoopbackHTTPRegistration,
		AllowLoopbackHTTPForOtherURLs: installation.IssuerValidation.AllowLoopbackHTTP,
	}
}

type Secrets struct {
	ProtocolKey  string `json:"protocolKey"`
	PhoneCodeKey string `json:"phoneCodeKey"`
	ProviderKey  string `json:"providerKey"`
}

// Client is the registration format used by legacy installation backups.
type Client = identity.OIDCClient

type Loaded struct {
	Installation
	ManagementDocsHost string
	SAMLSigning        *SAMLSigning
	Secrets            Secrets
	SigningKey         *rsa.PrivateKey
	KeyID              string
	PublicKeys         map[string]*rsa.PublicKey
}

func ReadJSON(file string, target any) error {
	handle, err := os.Open(file)
	if err != nil {
		return err
	}
	defer handle.Close()
	decoder := json.NewDecoder(io.LimitReader(handle, MaximumFileSize+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errors.New("invalid configuration JSON")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("configuration must contain one JSON value")
	}
	info, err := handle.Stat()
	if err != nil || info.Size() > MaximumFileSize {
		return errors.New("configuration file is too large")
	}
	return nil
}

// ReadInstallation also accepts the previous single-switch configuration.
func ReadInstallation(directory string) (Installation, error) {
	var disk struct {
		Installation
		Legacy           *bool             `json:"allowLoopbackHttp"`
		IssuerValidation *IssuerValidation `json:"issuerValidation"`
		OIDC             *OIDC             `json:"oidc"`
	}
	if err := ReadJSON(filepath.Join(directory, "memberid.json"), &disk); err != nil {
		return Installation{}, err
	}
	if disk.Legacy != nil {
		if disk.IssuerValidation != nil || disk.OIDC != nil {
			return Installation{}, errors.New("replace allowLoopbackHttp with issuerValidation and oidc before combining settings")
		}
		disk.Installation.IssuerValidation.AllowLoopbackHTTP = *disk.Legacy
		disk.Installation.OIDC.LoginRedirectURIs.AllowLoopbackHTTPRegistration = *disk.Legacy
	} else {
		if disk.IssuerValidation != nil {
			disk.Installation.IssuerValidation = *disk.IssuerValidation
		}
		if disk.OIDC != nil {
			disk.Installation.OIDC = *disk.OIDC
		}
	}
	return disk.Installation, nil
}

func Load(directory string) (*Loaded, error) {
	return load(directory, nil, false)
}

// Signing inspection can read an expired certificate without making it usable
// by a running server. An override validates candidate files before activation.
func load(directory string, samlOverride *SAML, inspectSigning bool) (*Loaded, error) {
	result := new(Loaded)
	installation, err := ReadInstallation(directory)
	if err != nil {
		return nil, err
	}
	result.Installation = installation
	if err := result.Installation.Validate(); err != nil {
		return nil, err
	}
	if samlOverride != nil {
		result.SAML = samlOverride
	}
	var signingErr error
	result.SAMLSigning, signingErr = readSAMLSigning(directory, result.SAML)
	if signingErr != nil {
		return nil, signingErr
	}
	if result.SAMLSigning != nil && !inspectSigning {
		if err := result.SAMLSigning.Validate(time.Now()); err != nil {
			return nil, err
		}
	}
	result.Secrets, err = ReadSecrets(filepath.Join(directory, result.SecretsFile))
	if err != nil {
		return nil, err
	}
	result.SigningKey, err = ReadSigningKey(filepath.Join(directory, result.SigningKeyFile))
	if err != nil {
		return nil, err
	}
	result.PublicKeys, err = ReadPublicKeys(filepath.Join(directory, result.PublicKeysFile))
	if err != nil {
		return nil, err
	}
	result.KeyID = KeyID(&result.SigningKey.PublicKey)
	if result.SAMLSigning != nil {
		if _, reused := result.PublicKeys[KeyID(&result.SAMLSigning.Key.PublicKey)]; reused {
			return nil, errors.New("SAML must use a separate signing key from OIDC")
		}
	}
	retained, ok := result.PublicKeys[result.KeyID]
	if !ok || !retained.Equal(&result.SigningKey.PublicKey) {
		return nil, errors.New("public key set must include the active signing key")
	}
	return result, nil
}

func (installation Installation) Validate() error {
	switch installation.DirectoryEvents.Delivery {
	case "", "persistentConnection":
	case "webhook":
		if !strings.HasPrefix(installation.Issuer, "https://") {
			return errors.New("directory webhooks require an HTTPS issuer")
		}
	default:
		return errors.New("directoryEvents.delivery must be persistentConnection or webhook")
	}
	if err := installation.LoginTimeoutMinutes.validate(); err != nil {
		return err
	}
	if err := installation.Footer.Validate(); err != nil {
		return err
	}
	if err := installation.validateShared(); err != nil {
		return err
	}
	if _, err := installation.PhoneSendLimitsPerHour.WithDefaults(); err != nil {
		return errors.New("phone send limits must be nonnegative; zero selects defaults")
	}
	for _, value := range installation.PhoneTrustedProxyCIDRs {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Is4In6() || prefix.Bits() == 0 {
			return errors.New("phone trusted proxies must be explicit IPv4 or IPv6 CIDRs, not all addresses")
		}
	}
	if !localFileName(installation.SigningKeyFile) || !localFileName(installation.SecretsFile) ||
		installation.ClientsFile != "" && !localFileName(installation.ClientsFile) {
		return errors.New("configuration references must be local file names")
	}
	return nil
}

func localFileName(file string) bool {
	return file != "" && !filepath.IsAbs(file) && filepath.Base(file) == file && file != "." && file != ".." && !strings.ContainsAny(file, `/\:`)
}

func (installation Installation) validateShared() error {
	if installation.AuthenticationEventRetentionDays < 0 || installation.AuthenticationEventRetentionDays > 36500 {
		return errors.New("authentication event retention must be 1 through 36500 days; zero selects 90 days")
	}
	if installation.ServiceDocumentation != "" {
		guide, err := identity.ParseExactURL(installation.ServiceDocumentation, false)
		if err != nil || guide.RawQuery != "" || guide.ForceQuery {
			return errors.New("serviceDocumentation must be an HTTPS URL without credentials, query or fragment")
		}
	}
	issuer, err := identity.ParseExactURL(installation.Issuer, installation.IssuerValidation.AllowLoopbackHTTP)
	if err != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.ForceQuery {
		return errors.New("issuer must be an exact HTTPS origin; loopback HTTP requires explicit development configuration")
	}
	if !localFileName(installation.PublicKeysFile) {
		return errors.New("configuration references must be local file names")
	}
	return nil
}

// ReadSecrets loads installation keys for both normal startup and offline
// operations that do not need access to the private signing key.
func ReadSecrets(path string) (Secrets, error) {
	// Source installations can retain the retired field in their recovery set.
	var diskSecrets struct {
		Secrets
		RetiredVerifier json.RawMessage `json:"managementSecretSha256"`
	}
	if err := ReadJSON(path, &diskSecrets); err != nil {
		return Secrets{}, err
	}
	if err := diskSecrets.Secrets.Validate(); err != nil {
		return Secrets{}, err
	}
	return diskSecrets.Secrets, nil
}

func (secrets Secrets) Validate() error {
	for _, value := range []string{secrets.ProtocolKey, secrets.PhoneCodeKey, secrets.ProviderKey} {
		decoded, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(decoded) != 32 {
			return errors.New("installation keys must encode 32 bytes")
		}
	}
	return nil
}

// LoadLegacyClients reads the installation-bound registry for a schema 26–28 backup.
func LoadLegacyClients(directory string, installation Installation) ([]Client, error) {
	if installation.ClientsFile == "" {
		return nil, errors.New("legacy installation must reference its OIDC client registry")
	}
	var clients []Client
	if err := ReadJSON(filepath.Join(directory, installation.ClientsFile), &clients); err != nil {
		return nil, err
	}
	if err := identity.ValidateLegacyOIDCClients(clients, installation.IssuerValidation.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	return clients, nil
}

func validHash(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

// AuthenticationEventRetention is shared by writers, cleanup, and query expiry.
func (installation Installation) AuthenticationEventRetention() time.Duration {
	days := installation.AuthenticationEventRetentionDays
	if days == 0 {
		days = 90
	}
	return time.Duration(days) * 24 * time.Hour
}
