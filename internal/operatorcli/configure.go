package operatorcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/sms"
)

type repeatedFlag []string

func (values *repeatedFlag) String() string         { return "" }
func (values *repeatedFlag) Set(value string) error { *values = append(*values, value); return nil }

func configure(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: memberid-operator config <init|check|export-jwks> | client <add|show|rotate-secret|set-audience|set-backchannel-logout|set-grant-limits>")
	}
	flags := flag.NewFlagSet(args[0]+" "+args[1], flag.ContinueOnError)
	flags.SetOutput(stderr)
	directory := flags.String("directory", "", "protected installation directory")
	switch args[0] {
	case "config":
		if args[1] == "export-jwks" {
			if err := flags.Parse(args[2:]); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return nil
				}
				return err
			}
			if *directory == "" || flags.NArg() != 0 {
				return errors.New("--directory is required; positional arguments are not accepted")
			}
			loaded, err := config.Load(*directory)
			if err != nil {
				return err
			}
			return json.NewEncoder(stdout).Encode(loaded.JWKS())
		}
		if args[1] != "init" && args[1] != "check" {
			return errors.New("unknown configuration operation")
		}
		var issuer string
		var allowIssuerHTTP, allowLoginRedirectHTTP bool
		if args[1] == "init" {
			flags.StringVar(&issuer, "issuer", "", "exact public issuer origin (HTTPS by default)")
			flags.BoolVar(&allowIssuerHTTP, "allow-loopback-http-issuer", false, "allow an HTTP issuer at 127.0.0.1 and associated development URLs")
			flags.BoolVar(&allowLoginRedirectHTTP, "allow-loopback-http-redirect-registration", false, "allow new exact HTTP login redirects at loopback IPs, localhost and names under .localhost")
		}
		if err := flags.Parse(args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if *directory == "" || flags.NArg() != 0 {
			return errors.New("--directory is required; positional arguments are not accepted")
		}
		if args[1] == "init" {
			if err := config.Initialize(*directory, issuer, allowIssuerHTTP, allowLoginRedirectHTTP); err != nil {
				return err
			}
		}
		loaded, err := config.Load(*directory)
		if err != nil {
			return err
		}
		phone, err := sms.FromEnvironment(os.Getenv)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(map[string]any{"valid": true, "issuer": loaded.Issuer, "keyId": loaded.KeyID, "phoneEnabled": phone != nil})
	case "client":
		if args[1] != "add" && args[1] != "show" && args[1] != "rotate-secret" && args[1] != "set-audience" && args[1] != "set-backchannel-logout" && args[1] != "set-grant-limits" {
			return errors.New("unknown client operation")
		}
		var client identity.OIDCClient
		var system bool
		var displayName, ownerOrganizationID, audience string
		var expectedRevision int64
		var secretFile string
		if args[1] == "rotate-secret" {
			flags.StringVar(&secretFile, "secret-file", "", "new file in a protected directory, requires --expected-revision")
			flags.Int64Var(&expectedRevision, "expected-revision", 0, "reviewed revision for protected secret delivery")
		}
		if args[1] == "add" || args[1] == "set-audience" {
			flags.StringVar(&audience, "audience", "", "ordinary Member application audience: ownerOnly or enrollable")
		}
		if args[1] == "set-audience" || args[1] == "set-backchannel-logout" || args[1] == "set-grant-limits" {
			flags.Int64Var(&expectedRevision, "expected-revision", 0, "current registration revision")
		}
		if args[1] == "add" || args[1] == "set-grant-limits" {
			initial := 0
			if args[1] == "set-grant-limits" {
				initial = -1 // Require explicit replacement of both limits, including a reset.
			}
			flags.IntVar(&client.GrantIdleMinutes, "grant-idle-minutes", initial, "grant inactivity in minutes (6-10080, 0 for issuer default)")
			flags.IntVar(&client.GrantMaxAgeMinutes, "grant-max-age-minutes", initial, "grant age from authentication in minutes (6-525600, 0 for issuer default)")
		}
		if args[1] != "add" {
			flags.StringVar(&client.ID, "id", "", "assigned client identifier")
		}
		var redirects, logouts, accountReturns repeatedFlag
		var disableLogout bool
		if args[1] == "set-backchannel-logout" {
			flags.BoolVar(&disableLogout, "disable", false, "remove the back-channel logout registration")
		}
		if args[1] == "add" || args[1] == "set-backchannel-logout" {
			flags.StringVar(&client.BackchannelLogoutURI, "backchannel-logout-uri", "", "HTTPS endpoint for signed Logout Tokens")
			flags.BoolVar(&client.BackchannelLogoutSessionRequired, "backchannel-logout-session-required", false, "require a session identifier in Logout Tokens")
		}
		if args[1] == "add" {
			flags.BoolVar(&client.ClientCredentials, "client-credentials", false, "allow organization-specific application identities to request management access tokens")
			flags.BoolVar(&client.ManagementCLI, "management-cli", false, "register a protected public client for MemberID CLI sign-in")
			flags.BoolVar(&system, "system", false, "protect an all-organization console client from administrative mutation")
			flags.StringVar(&displayName, "name", "", "application display name (defaults to the generated ID)")
			flags.StringVar(&ownerOrganizationID, "owner-organization", "", "organization that owns the registration")
			flags.Var(&redirects, "redirect", "exact callback URL; repeat for multiple URLs")
			flags.Var(&logouts, "post-logout-redirect", "exact post-logout URL")
			flags.Var(&accountReturns, "account-return", "exact account-management return URL")
			flags.StringVar(&client.SubjectKind, "subject", "member", "member, or explicitly authorized factor identity")
			flags.BoolVar(&client.ManagementAccess, "management-access", false, "allow a protected Member client to request management API access")
			flags.StringVar(&client.EvidenceScope, "evidence-scope", "", "custom scope releasing identity evidence")
			flags.StringVar(&client.EvidenceAudience, "evidence-audience", "", "fixed resource audience for identity evidence")
			flags.BoolVar(&client.Refresh, "refresh", false, "allow refresh with approved offline_access")
			flags.BoolVar(&client.SessionRefresh, "session-refresh", false, "rotate refresh tokens only during the source sign-in")
			flags.BoolVar(&client.Preauthorized, "preauthorized", false, "operator grants consent to registered scope policy")
		}
		if err := flags.Parse(args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if *directory == "" || (args[1] != "add" && client.ID == "") || flags.NArg() != 0 {
			return errors.New("provide --directory and, except for add, --id; positional arguments are not accepted")
		}
		secret := config.RandomSecret()
		client.SecretSHA256 = config.SecretHash(secret)
		client.RedirectURIs, client.PostLogoutRedirectURIs, client.AccountReturnURIs = redirects, logouts, accountReturns
		if client.ManagementCLI {
			if len(redirects) != 0 {
				return errors.New("--management-cli uses its registered loopback callback")
			}
			system, client.ManagementAccess = true, true
			client.RedirectURIs = []string{identity.ManagementCLIRedirect}
			client.SecretSHA256 = ""
		}
		installation, err := config.Load(*directory)
		if err != nil {
			return err
		}
		store, err := identity.Open(ctx, os.Getenv("MEMBERID_DATABASE_URL"))
		if err != nil {
			return err
		}
		defer store.Close()
		principal := identity.OperatorPrincipal()
		if args[1] == "show" {
			reg, err := store.OIDCClient(ctx, client.ID)
			if err != nil {
				return err
			}
			return json.NewEncoder(stdout).Encode(reg.Application())
		}
		if args[1] == "set-grant-limits" {
			if expectedRevision < 1 || client.GrantIdleMinutes < 0 || client.GrantMaxAgeMinutes < 0 {
				return errors.New("provide --expected-revision, --grant-idle-minutes and --grant-max-age-minutes")
			}
			app, err := store.SetOIDCGrantLimits(ctx, principal, client.ID, expectedRevision, client.OIDCGrantLimits)
			if err != nil {
				return err
			}
			return json.NewEncoder(stdout).Encode(app)
		}
		if args[1] == "set-backchannel-logout" {
			if disableLogout == (client.BackchannelLogoutURI != "") || expectedRevision < 1 {
				return errors.New("provide --expected-revision and either --backchannel-logout-uri or --disable")
			}
			app, err := store.SetBackchannelLogout(ctx, principal, client.ID, expectedRevision, client.BackchannelLogoutURI, client.BackchannelLogoutSessionRequired, installation.OIDCURLPolicy())
			if err != nil {
				return err
			}
			return json.NewEncoder(stdout).Encode(app)
		}
		if args[1] == "set-audience" {
			reg, err := store.OIDCClient(ctx, client.ID)
			if err != nil {
				return err
			}
			service := identity.NewManagementService(store, nil, nil, 0)
			app, err := service.SetOIDCAudience(ctx, principal, reg.OwnerOrganizationID, client.ID, audience, expectedRevision)
			if err != nil {
				return err
			}
			return json.NewEncoder(stdout).Encode(app)
		}
		var fileRotation bool
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "secret-file" || f.Name == "expected-revision" {
				fileRotation = true
			}
		})
		if args[1] == "rotate-secret" && fileRotation {
			if expectedRevision < 1 || secretFile == "" {
				return errors.New("provide both --secret-file and --expected-revision")
			}
			app, err := store.RotateOperatorClientSecret(ctx, principal, client.ID, expectedRevision, client.SecretSHA256, func() error {
				return config.WriteExclusive(secretFile, []byte(secret+"\n"))
			})
			if err != nil {
				return err
			}
			return json.NewEncoder(stdout).Encode(identity.OperatorClientResult{ClientID: app.ClientID, Revision: app.Revision, Status: "rotated"})
		}
		if args[1] == "add" {
			if audience != "" && ((audience != identity.OIDCOwnerOnly && audience != identity.OIDCEnrollable) || system || client.SubjectKind != "member") {
				return errors.New("invalid audience for this client")
			}
			if ownerOrganizationID == "" {
				ownerOrganizationID = store.SystemOrganizationID()
			}
			var application identity.OIDCApplication
			application, err = store.CreateOIDCClient(ctx, principal, identity.OIDCClientRegistration{
				Client: client, DisplayName: displayName, System: system, OwnerOrganizationID: ownerOrganizationID, Published: audience == identity.OIDCEnrollable,
			}, installation.OIDCURLPolicy())
			client.ID = application.ClientID
		} else {
			_, err = store.RotateOIDCClientSecret(ctx, principal, "", client.ID, 0, client.SecretSHA256)
		}
		if err != nil {
			return err
		}
		if client.ManagementCLI {
			return json.NewEncoder(stdout).Encode(map[string]string{"client_id": client.ID})
		}
		return json.NewEncoder(stdout).Encode(map[string]string{"client_id": client.ID, "client_secret": secret})
	}
	return errors.New("unknown configuration command")
}
