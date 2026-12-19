package operatorcli

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/recovery"
)

func databaseUpgrade(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("database "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	var directory, backup, pgDump, manifestFile, previousFile string
	var maintenance bool
	var manifest, digest, quiet, stage, report, directoryPreflightFile string
	if args[0] == "application-id-plan" {
		flags.StringVar(&directory, "directory", "", "protected installation directory")
		flags.StringVar(&manifestFile, "output-file", "", "new application ID manifest file")
		flags.StringVar(&previousFile, "previous-manifest", "", "retain assignments from an existing manifest")
	} else if args[0] == "upgrade" {
		flags.StringVar(&directoryPreflightFile, "directory-preflight", "", "compare the locked directory inventory with a reviewed preflight JSON file")
		flags.StringVar(&manifest, "manifest", "", "reviewed resource ID manifest")
		flags.StringVar(&digest, "manifest-sha256", "", "independently recorded manifest SHA-256")
		flags.StringVar(&quiet, "quiet-since", "", "RFC3339 upper bound on pre-cutover token issuance")
		flags.StringVar(&stage, "stage-directory", "", "verified paired settings directory")
		flags.StringVar(&report, "review-report", "", "new protected file for approvals requiring review")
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
		var cutover *identity.IDCutover
		if version == 52 {
			data, err := os.ReadFile(manifest)
			if err != nil || idDigest(data) != digest {
				return identity.UpgradePreparation{}, errors.New("provide --manifest and its separately reviewed --manifest-sha256")
			}
			stop, err := time.Parse(time.RFC3339, quiet)
			if err != nil {
				return identity.UpgradePreparation{}, errors.New("provide an RFC3339 --quiet-since")
			}
			pin, _ := hex.DecodeString(digest)
			cutover = &identity.IDCutover{Manifest: data, Digest: [32]byte(pin), QuietSince: stop}
			if report != "" {
				cutover.SaveReport = func(required []identity.APIReviewRequired) error {
					data, err := json.MarshalIndent(required, "", "  ")
					if err != nil {
						return err
					}
					return config.WriteExclusive(report, append(data, '\n'))
				}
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
		if cutover != nil {
			directory := filepath.Join(backup, "installation")
			cutover.Installation, err = idManifestInstallation(directory)
			if err != nil {
				return identity.UpgradePreparation{}, err
			}
			if cutover.Installation.Console != nil {
				client, secret, err := config.ReadConsoleConfiguration(directory)
				if err != nil || secret == "" || stage == "" {
					return identity.UpgradePreparation{}, errors.New("verify paired console configuration with --stage-directory")
				}
				cutover.ConsoleSecretHash = config.SecretHash(secret)
				cutover.VerifyConsole = func(target string) error {
					return stageIDSettings(installation.Installation, client, stage, target, true)
				}
			} else if stage != "" {
				return identity.UpgradePreparation{}, errors.New("unexpected --stage-directory without a console")
			}
		}
		prepared := identity.UpgradePreparation{Cutover: cutover, ApplicationIDs: assignments, Backup: receipt, ProviderKey: key,
			Issuer: installation.Installation.Issuer, ReviewDirectory: reviewDirectoryUpgrade(directoryPreflightFile)}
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
	settings, secret, err := config.ReadConsoleConfiguration(directory)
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
