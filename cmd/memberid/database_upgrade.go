package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/recovery"
)

func databaseUpgrade(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("database "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	var directory, backup, pgDump, manifestFile, previousFile string
	var maintenance bool
	if args[0] == "application-id-plan" {
		flags.StringVar(&directory, "directory", "", "protected installation directory")
		flags.StringVar(&manifestFile, "output-file", "", "new application ID manifest file")
		flags.StringVar(&previousFile, "previous-manifest", "", "retain assignments from an existing manifest")
	} else if args[0] == "upgrade" {
		flags.StringVar(&manifestFile, "application-id-manifest", "", "reviewed application ID manifest")
		flags.StringVar(&directory, "directory", "", "protected installation directory")
		flags.StringVar(&backup, "backup-directory", "", "new recovery directory outside the installation")
		flags.StringVar(&pgDump, "pg-dump", "pg_dump", "PostgreSQL 18 pg_dump executable")
		flags.BoolVar(&maintenance, "maintenance-confirmed", false, "all service replicas, operator/configuration writers and automatic restarts are stopped")
	} else if args[0] == "backup-check" {
		flags.StringVar(&backup, "backup-directory", "", "recovery directory to verify")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if args[0] == "backup-check" {
		if backup == "" {
			return errors.New("--backup-directory is required")
		}
		manifest, receipt, err := recovery.Verify(backup)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(struct {
			SchemaVersion int `json:"schemaVersion"`
			identity.UpgradeBackup
		}{manifest.SchemaVersion, receipt})
	}
	databaseURL := os.Getenv("MEMBERID_DATABASE_URL")
	if args[0] == "application-id-plan" {
		if manifestFile == "" || directory == "" {
			return errors.New("planning requires --directory and --output-file")
		}
		var previous []identity.ApplicationIDAssignment
		if previousFile != "" {
			var err error
			previous, err = readApplicationIDManifest(previousFile)
			if err != nil {
				return err
			}
		}
		plan, err := identity.PlanApplicationIDs(ctx, databaseURL, func() ([]identity.OIDCClientRegistration, error) { return legacyOIDCRegistrations(directory) }, previous)
		if err != nil {
			return err
		}
		data, err := json.MarshalIndent(plan, "", "  ")
		if err != nil {
			return err
		}
		return config.WriteExclusive(manifestFile, append(data, '\n'))
	}
	if args[0] == "upgrade-plan" {
		plan, err := identity.InspectDatabase(ctx, databaseURL)
		if err != nil {
			return err
		}
		if err := json.NewEncoder(stdout).Encode(plan); err != nil {
			return err
		}
		if !plan.Supported {
			return identity.ErrUpgradeUnsupported
		}
		return nil
	}
	if directory == "" || backup == "" || !maintenance {
		return errors.New("upgrade requires --directory, --backup-directory and --maintenance-confirmed")
	}
	result, err := identity.UpgradeDatabase(ctx, databaseURL, func(ctx context.Context, snapshot string, version int) (identity.UpgradePreparation, error) {
		var assignments []identity.ApplicationIDAssignment
		if version < 32 {
			var err error
			assignments, err = readApplicationIDManifest(manifestFile)
			if err != nil {
				return identity.UpgradePreparation{}, err
			}
		}
		receipt, err := recovery.Create(ctx, databaseURL, directory, backup, pgDump, snapshot, version)
		if err != nil {
			return identity.UpgradePreparation{}, err
		}
		installation, err := config.Load(filepath.Join(backup, "installation"))
		if err != nil {
			return identity.UpgradePreparation{}, err
		}
		key, err := base64.StdEncoding.DecodeString(installation.Secrets.ProviderKey)
		if err != nil {
			return identity.UpgradePreparation{}, err
		}
		prepared := identity.UpgradePreparation{ApplicationIDs: assignments, Backup: receipt, ProviderKey: key}
		if version >= 29 {
			return prepared, nil
		}
		prepared.OIDCClients, err = legacyOIDCRegistrations(filepath.Join(backup, "installation"))
		return prepared, err
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

// Read from the completed recovery set so imported registrations and the
// paired installation are kept together even if the live files later change.
func legacyOIDCRegistrations(directory string) ([]identity.OIDCClientRegistration, error) {
	installation, err := config.ReadInstallation(directory)
	if err != nil {
		return nil, err
	}
	clients, err := config.LoadLegacyClients(directory, installation)
	if err != nil {
		return nil, err
	}
	settings, secret, err := consoleConfiguration(directory)
	consolePresent := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var registrations []identity.OIDCClientRegistration
	consoleFound := false
	for _, client := range clients {
		registration := identity.OIDCClientRegistration{Client: client, DisplayName: client.ID}
		if consolePresent && client.ID == settings.ClientID {
			if client.OrganizationID != "" || client.SubjectKind != "member" || client.SecretSHA256 != config.SecretHash(secret) ||
				!slices.Contains(client.RedirectURIs, settings.Origin+"/auth/callback") {
				return nil, errors.New("legacy console client and its configured credential or callback do not match")
			}
			registration.System, consoleFound = true, true
			registration.DisplayName = "MemberID 管理台"
		}
		registrations = append(registrations, registration)
	}
	if consolePresent && !consoleFound {
		return nil, errors.New("configured legacy console client is missing from the registry")
	}
	return registrations, nil
}

func readApplicationIDManifest(file string) ([]identity.ApplicationIDAssignment, error) {
	if file == "" {
		return nil, errors.New("provide the reviewed --application-id-manifest produced by database application-id-plan")
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	decoder := json.NewDecoder(f)
	decoder.DisallowUnknownFields()
	var rows []identity.ApplicationIDAssignment
	if err := decoder.Decode(&rows); err != nil {
		return nil, err
	}
	if rows == nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid application ID manifest")
	}
	return rows, nil
}
