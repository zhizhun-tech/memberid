package operatorcli

import (
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func consoleProof(directory string) (*identity.ConsoleAdoption, error) {
	settings, secret, err := config.ReadConsoleConfiguration(directory)
	if err != nil {
		return nil, err
	}
	if secret == "" {
		return nil, errors.New("console client secret file is empty")
	}
	return &identity.ConsoleAdoption{ClientID: settings.ClientID, Origin: settings.Origin, SecretHash: config.SecretHash(secret)}, nil
}

func inspectConsole() *cobra.Command {
	var directory string
	cmd := &cobra.Command{
		Use: "inspect-console", Short: "Check the configured console client before adoption", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if directory == "" {
				return errors.New("provide --directory")
			}
			console, err := consoleProof(directory)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			store, err := identity.Open(ctx, os.Getenv("MEMBERID_DATABASE_URL"))
			if err != nil {
				return err
			}
			defer store.Close()
			report, err := store.InspectConsole(ctx, identity.OperatorPrincipal(), *console)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
		},
	}
	cmd.Flags().StringVar(&directory, "directory", "", "protected installation with console.json")
	return cmd
}

func registerClient() *cobra.Command {
	var req identity.OperatorClientRequest
	var directory, secretFile, adoptID, portalOrigin string
	var portalLogout bool
	var revision int64
	cmd := &cobra.Command{
		Use: "register", Short: "Register a client once or check an existing reference", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if directory == "" || req.Reference == "" || req.DisplayName == "" {
				return errors.New("provide --directory, --reference and --name")
			}
			installation, err := config.ReadInstallation(directory)
			if err != nil {
				return err
			}
			if err := installation.Validate(); err != nil {
				return err
			}
			req.Issuer = installation.Issuer
			// Expand the installation shortcut into an ordinary web registration.
			// The issuer never infers a profile from a name or reference.
			if cmd.Flags().Changed("portal-origin") {
				if req.Profile != "web" || !req.Refresh || cmd.Flags().Changed("redirect") || cmd.Flags().Changed("backchannel-logout-uri") {
					return errors.New("use --portal-origin with --profile web --refresh and no separate callback flags")
				}
				u, err := identity.ParseExactURL(portalOrigin, false)
				if err != nil || portalOrigin != "https://"+u.Host || strings.HasSuffix(u.Host, ":") || strings.EqualFold(portalOrigin, req.Issuer) {
					return errors.New("provide a distinct HTTPS portal origin without a trailing slash")
				}
				req.RedirectURIs = []string{portalOrigin + "/auth/callback"}
				if portalLogout {
					req.BackchannelLogoutURI = portalOrigin + "/auth/backchannel-logout"
				}
			} else if cmd.Flags().Changed("portal-backchannel-logout") {
				return errors.New("--portal-backchannel-logout requires --portal-origin")
			}
			var secretHash string
			var deliver func() error
			if cmd.Flags().Changed("adopt-console") || cmd.Flags().Changed("expected-revision") {
				if adoptID == "" || revision < 1 || cmd.Flags().Changed("secret-file") {
					return errors.New("adoption requires --adopt-console and --expected-revision without secret delivery")
				}
				req.Console, err = consoleProof(directory)
				if err != nil {
					return err
				}
				if req.Console.ClientID != adoptID {
					return errors.New("reviewed client differs from console.json")
				}
				req.Console.ExpectedRevision = revision
			} else if cmd.Flags().Changed("secret-file") {
				if secretFile == "" || req.Profile == "native" {
					return errors.New("only confidential clients accept a new secret file")
				}
				secret := config.RandomSecret()
				secretHash = config.SecretHash(secret)
				deliver = func() error { return config.WriteExclusive(secretFile, []byte(secret+"\n")) }
			}
			ctx := cmd.Context()
			store, err := identity.Open(ctx, os.Getenv("MEMBERID_DATABASE_URL"))
			if err != nil {
				return err
			}
			defer store.Close()
			result, err := store.RegisterOperatorClient(ctx, identity.OperatorPrincipal(), req, secretHash, deliver)
			if err != nil {
				return err
			}
			if err := json.NewEncoder(cmd.OutOrStdout()).Encode(result); err != nil {
				return err
			}
			if result.Status == "drift" {
				return errors.New("registration differs, review the reported fields before changing the client")
			}
			return nil
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&directory, "directory", "", "protected installation directory")
	flags.StringVar(&req.Reference, "reference", "", "stable installation reference")
	flags.StringVar(&req.Profile, "profile", "", "web, native or application")
	flags.StringVar(&req.DisplayName, "name", "", "client display name")
	flags.StringVar(&req.Resource, "resource", "", "exact management resource for web and native clients")
	flags.StringArrayVar(&req.RedirectURIs, "redirect", nil, "exact callback, repeat for additional web callbacks")
	flags.StringVar(&portalOrigin, "portal-origin", "", "set the Admin Portal web callbacks from this HTTPS origin")
	flags.BoolVar(&portalLogout, "portal-backchannel-logout", true, "register signed session logout with --portal-origin")
	flags.StringVar(&req.BackchannelLogoutURI, "backchannel-logout-uri", "", "optional HTTPS endpoint for signed web session logout")
	flags.StringVar(&req.OwnerOrganizationID, "owner-organization", "", "organization ID for an application")
	flags.BoolVar(&req.ClientCredentials, "client-credentials", false, "enable Client Credentials for an application")
	flags.BoolVar(&req.Refresh, "refresh", false, "allow explicit offline_access with approval")
	flags.BoolVar(&req.Preauthorized, "preauthorized", false, "preauthorize the web client's scope policy")
	flags.StringVar(&secretFile, "secret-file", "", "new file in a protected directory for a confidential client")
	flags.StringVar(&adoptID, "adopt-console", "", "explicitly enable management on this configured console client ID")
	flags.Int64Var(&revision, "expected-revision", 0, "reviewed revision for console adoption")
	return cmd
}
