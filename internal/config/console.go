package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type ConsoleSettings struct {
	Origin           string `json:"origin"`
	ClientID         string `json:"clientId"`
	ClientSecretFile string `json:"clientSecretFile"`
	IssuerCAFile     string `json:"issuerCaFile,omitempty"`
}

// ReadConsoleSettings resolves the optional CA relative to this installation,
// including when the caller is verifying an offline recovery copy.
func ReadConsoleSettings(directory string) (ConsoleSettings, error) {
	var settings ConsoleSettings
	if err := ReadJSON(filepath.Join(directory, "console.json"), &settings); err != nil {
		return ConsoleSettings{}, err
	}
	if file := settings.IssuerCAFile; file != "" {
		if !filepath.IsLocal(file) || filepath.Base(file) != file || file == "." || strings.ContainsAny(file, `/\:`) {
			return ConsoleSettings{}, errors.New("issuer CA must be a local certificate filename")
		}
		settings.IssuerCAFile = filepath.Join(directory, file)
	}
	return settings, nil
}

// LoadIssuerCA uses the same offline PEM check for startup, staging and recovery.
// Only an omitted issuerCaFile selects the system trust store.
func (settings ConsoleSettings) LoadIssuerCA() (*x509.CertPool, error) {
	file := settings.IssuerCAFile
	if file == "" {
		return nil, nil
	}
	roots := x509.NewCertPool()
	data, err := os.ReadFile(file)
	if err == nil && roots.AppendCertsFromPEM(data) {
		return roots, nil
	}
	reason := "contains no readable PEM certificates"
	if err != nil {
		reason = "is missing or unreadable"
	}
	return nil, fmt.Errorf("console issuer CA %q (console.json issuerCaFile) %s. Check permissions or restore the installation's PEM bundle from a trusted backup or the CA administrator", filepath.Base(file), reason)
}
