package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/console"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func idManifest(ctx context.Context, databaseURL, action string, args []string, stdout io.Writer) error {
	usage := errors.New("usage: memberid database id-migration-plan <create|verify|reconcile> --directory PATH [--manifest FILE] [--output-file FILE] [--report-file FILE]")
	var directory, input, output, report string
	files := map[string]*string{"--directory": &directory}
	if action != "create" {
		files["--manifest"] = &input
		files["--report-file"] = &report
	}
	if action != "verify" {
		files["--output-file"] = &output
	}
	for len(args) > 0 {
		ptr := files[args[0]]
		if ptr == nil || *ptr != "" || len(args) < 2 || args[1] == "" || strings.HasPrefix(args[1], "--") {
			return usage
		}
		*ptr = args[1]
		args = args[2:]
	}
	if directory == "" || action != "create" && input == "" || action != "verify" && output == "" || report != "" && report == output {
		return usage
	}

	installation, err := idManifestInstallation(directory)
	if err != nil {
		return err
	}
	var previous []byte
	if input != "" {
		previous, err = os.ReadFile(input)
		if err != nil {
			return err
		}
	}
	data, changes, planErr := identity.PlanIDReassignment(ctx, databaseURL, installation, action, previous)
	if changes == nil {
		return planErr
	}
	if report != "" {
		detail, err := json.MarshalIndent(changes, "", "  ")
		if err != nil {
			return err
		}
		if err := config.WriteExclusive(report, append(detail, '\n')); err != nil {
			return err
		}
	}
	summary := struct {
		Added            int    `json:"added"`
		Missing          int    `json:"missing"`
		Changed          int    `json:"changed"`
		VerifiersChanged bool   `json:"verifiersChanged"`
		SHA256           string `json:"manifestSha256,omitempty"`
	}{Added: len(changes.Added), Missing: len(changes.Missing), Changed: len(changes.Changed), VerifiersChanged: changes.VerifiersChanged}
	if planErr == nil {
		if output != "" {
			if err := config.WriteExclusive(output, data); err != nil {
				return err
			}
		}
		sum := sha256.Sum256(data)
		summary.SHA256 = hex.EncodeToString(sum[:])
	}
	if err := json.NewEncoder(stdout).Encode(summary); err != nil {
		return err
	}
	return planErr
}

func idManifestInstallation(directory string) (identity.IDManifestInstallation, error) {
	var result identity.IDManifestInstallation
	settings, err := config.ReadInstallation(directory)
	if err != nil || settings.Validate() != nil {
		return result, errors.New("invalid installation for ID reassignment")
	}
	var secrets config.Secrets
	if err := config.ReadJSON(filepath.Join(directory, settings.SecretsFile), &secrets); err != nil || secrets.Validate() != nil {
		return result, errors.New("invalid installation keys for ID reassignment")
	}
	result.Issuer = settings.Issuer
	result.ProtocolKey, err = base64.StdEncoding.DecodeString(secrets.ProtocolKey)
	if err != nil {
		return result, err
	}
	var client console.Settings
	if err := config.ReadJSON(filepath.Join(directory, "console.json"), &client); err == nil {
		result.Console = &identity.ConsoleReference{ClientID: client.ClientID, Origin: client.Origin}
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, errors.New("could not read console.json for ID migration planning")
	}
	return result, nil
}
