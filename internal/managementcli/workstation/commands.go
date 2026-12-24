// Package workstation implements the independent MemberID management CLI.
package workstation

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/managementsdk"
)

// CLI accepts a platform trust store and a system browser launcher. Zero values
// use the OS defaults. No installation settings or credentials are needed.
type CLI struct {
	Version     string
	ProfileDir  string
	Terminal    string
	RootCAs     *x509.CertPool
	OpenBrowser func(string) error
}

type failure struct {
	Error     string       `json:"error"`
	Status    int          `json:"status,omitempty"`
	RequestID string       `json:"requestId,omitempty"`
	Problem   *api.Problem `json:"problem,omitempty"`
}

var (
	errService      = errors.New("supply a valid --organization and --subject for inspect or --name and --creation-key for create")
	errName         = errors.New("supply an organization display name with --name")
	errMemberCreate = errors.New("supply --organization ID and --name for the new Member")
	errTarget       = errors.New("supply valid --organization and --member IDs")
	errResult       = errors.New("no confirmed result, check the operation or receipt before resubmitting")
)

func report(out io.Writer, err error) int {
	f := failure{Error: err.Error()}
	exit := 1
	if response, ok := errors.AsType[*managementsdk.HTTPError](err); ok {
		f.Status, f.RequestID, f.Problem = response.StatusCode, response.RequestID, response.Problem
		switch {
		case errors.Is(err, managementsdk.ErrFreshAuthentication):
			exit, f.Error = 3, "run memberid login --fresh, check memberid me and review the target before submitting again"
		case response.StatusCode == 401:
			exit, f.Error = 3, "authorization rejected, run memberid login and review the operation before resubmitting"
		case response.StatusCode == 403:
			exit, f.Error = 4, "the current administrator lacks permission"
		case errors.Is(err, managementsdk.ErrConflict):
			exit, f.Error = 5, "review the current state and any reported impact before resubmitting"
		case errors.Is(err, managementsdk.ErrUnavailable):
			exit, f.Error = 6, "management service unavailable, check the outcome before resubmitting"
		}
	} else if errors.Is(err, errExpired) || errors.Is(err, managementsdk.ErrAccessToken) {
		exit, f.Error = 3, errExpired.Error()
	} else if errors.Is(err, errResult) {
		exit = 6
	} else if err == errName || err == errMemberCreate || err == errTarget || err == errService || errors.Is(err, errDirectory) {
		exit = 2
	} else if errors.Is(err, managementsdk.ErrRequest) {
		exit, f.Error = 2, "use a documented management method, /api/v1 path and JSON body"
	}
	_ = json.NewEncoder(out).Encode(f)
	return exit
}

// Never print HTTP library errors, which can include URLs or untrusted bodies.
func requestError(err error) error {
	if _, ok := errors.AsType[*managementsdk.HTTPError](err); ok || errors.Is(err, managementsdk.ErrRequest) || errors.Is(err, managementsdk.ErrAccessToken) {
		return err
	}
	return errResult
}

func respond(out io.Writer, r *http.Response, body []byte) error {
	return respondWithReview(out, r, body, nil)
}

func respondWithReview(out io.Writer, r *http.Response, body []byte, review []string) error {
	result := struct {
		Status    int             `json:"status"`
		RequestID string          `json:"requestId,omitempty"`
		Location  string          `json:"location,omitempty"`
		Result    json.RawMessage `json:"result,omitempty"`
		Review    []string        `json:"review,omitempty"`
	}{r.StatusCode, r.Header.Get("X-Request-ID"), r.Header.Get("Location"), body, review}
	if (r.StatusCode != 204 && !json.Valid(body)) || json.NewEncoder(out).Encode(result) != nil {
		return errResult
	}
	return nil
}

type invocation struct {
	cli CLI
	sdk *managementsdk.Client
}

// Run executes one explicit action. Neither sign-in nor confirmation repeats it.
func (cli CLI) Run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	run := invocation{cli: cli}
	root := &cobra.Command{Use: "memberid", Short: "Manage MemberID with a signed-in Member", SilenceErrors: true, SilenceUsage: true}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetArgs(args)
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)
	root.Long = "Manage MemberID with a signed-in Member. Initialize MEMBERID_SESSION once per terminal with memberid session start, then use memberid switch ALIAS."
	root.AddCommand(&cobra.Command{Use: "version", Short: "Print the program version", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		return json.NewEncoder(out).Encode(map[string]string{"version": cli.Version})
	}})
	run.sessionCommands(root, ctx, out, errOut)
	run.requests(root, ctx, out)
	run.members(root, ctx, out)
	run.services(root, ctx, out)
	run.directory(root)
	started := false
	root.PersistentPreRun = func(*cobra.Command, []string) { started = true }
	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}
	if !started {
		message := "invalid command, use memberid --help"
		for _, arg := range args {
			if arg == "--profile" || strings.HasPrefix(arg, "--profile=") {
				message = "--profile was removed. Use login --alias NAME to add an account. Initialize MEMBERID_SESSION with memberid session start and run memberid switch NAME once per terminal"
				break
			}
		}
		_ = json.NewEncoder(errOut).Encode(failure{Error: message})
		return 2
	}
	return report(errOut, err)
}

func (run *invocation) sessionCommands(root *cobra.Command, ctx context.Context, out, errOut io.Writer) {
	cli := run.cli
	cli.terminalCommands(root, out)
	var alias string
	var settings session
	var fresh, manual bool
	login := &cobra.Command{Use: "login", Short: "Reauthorize the active account or sign in with --alias NAME", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		before, err := cli.accounts()
		if err != nil {
			return err
		}
		if alias == "" {
			if before.active == "" {
				return errors.New("specify --alias NAME to sign in or use memberid switch ALIAS first")
			}
			alias = before.active
		}
		if !profileName.MatchString(alias) {
			return errProfile
		}
		if saved, ok := before.Accounts[alias]; ok {
			if settings.Issuer != "" && settings.Issuer != saved.Issuer ||
				settings.API != "" && settings.API != saved.API ||
				settings.ClientID != "" && settings.ClientID != saved.ClientID {
				return errCollision
			}
			settings = session{Issuer: saved.Issuer, API: saved.API, ClientID: saved.ClientID, MemberID: saved.MemberID, OrganizationID: saved.OrganizationID}
		}
		s, err := cli.login(ctx, settings, fresh, manual, errOut)
		if err != nil {
			return err
		}
		name, err := cli.remember(before, alias, s)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"alias": name, "issuer": s.Issuer, "api": s.API, "clientId": s.ClientID, "memberId": s.MemberID, "organizationId": s.OrganizationID, "expiresAt": s.ExpiresAt})
	}}
	login.Flags().StringVar(&alias, "alias", "", "account to add or reauthorize (default: active account)")
	login.Flags().StringVar(&settings.Issuer, "issuer", "", "issuer HTTPS origin")
	login.Flags().StringVar(&settings.API, "api", "", "management HTTPS origin")
	login.Flags().StringVar(&settings.ClientID, "client-id", "", "public workstation client ID")
	login.Flags().BoolVar(&fresh, "fresh", false, "require a new authentication for a reviewed action")
	login.Flags().BoolVar(&manual, "manual", false, "print the sign-in URL for the system browser instead of opening it")
	root.AddCommand(login)
	root.AddCommand(&cobra.Command{Use: "accounts", Short: "List local accounts and expiry without checking permissions", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		book, err := cli.accounts()
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"items": book.list()})
	}})
	var all bool
	logout := &cobra.Command{Use: "logout [alias]", Short: "Remove local CLI authorizations only", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if all && len(args) != 0 {
			return errProfile
		}
		var name string
		err := cli.update(func(book *catalog) error {
			if all {
				clear(book.Accounts)
				return nil
			}
			name = book.active
			if len(args) > 0 {
				name = args[0]
			}
			if name == "" {
				return errSelection
			}
			s, ok := book.Accounts[name]
			if !ok {
				return errSession
			}
			for alias, a := range book.Accounts {
				if a.sameAccount(s) {
					delete(book.Accounts, alias)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if all {
			name = "--all"
		}
		return json.NewEncoder(out).Encode(map[string]string{"loggedOut": name})
	}}
	logout.Flags().BoolVar(&all, "all", false, "remove every account from this user's local CLI")
	root.AddCommand(logout)
}

func (run *invocation) connect(*cobra.Command, []string) error {
	if run.cli.Terminal == "" {
		return errTerminal
	}
	book, err := run.cli.accounts()
	if err != nil {
		return err
	}
	s, ok := book.Accounts[book.active]
	if !ok {
		return errSelection
	}
	run.sdk, err = run.cli.client(s)
	return err
}

func (run *invocation) requests(root *cobra.Command, ctx context.Context, out io.Writer) {
	var confirmation string
	root.AddCommand(&cobra.Command{Use: "me", Short: "Show the current administrator", Args: cobra.NoArgs, PreRunE: run.connect, RunE: func(*cobra.Command, []string) error {
		r, err := run.sdk.GetCurrentAdministratorWithResponse(ctx, nil)
		if err != nil {
			return requestError(err)
		}
		if r.JSON200 == nil {
			return errResult
		}
		return respond(out, r.HTTPResponse, r.Body)
	}})
	root.AddCommand(&cobra.Command{Use: "identities", Short: "List eligible administrator identities for the current sign-in", Args: cobra.NoArgs, PreRunE: run.connect, RunE: func(*cobra.Command, []string) error {
		items := []api.EligibleIdentity{}
		for item, err := range run.sdk.EligibleIdentities(ctx, 50) {
			if err != nil {
				return requestError(err)
			}
			items = append(items, item)
		}
		return json.NewEncoder(out).Encode(map[string]any{"items": items})
	}})

	var empty bool
	request := &cobra.Command{Use: "request METHOD PATH", Short: "Call a documented /api/v1 operation, reading JSON mutations from stdin", Args: cobra.ExactArgs(2), PreRunE: run.connect, RunE: func(cmd *cobra.Command, args []string) error {
		var body io.Reader
		if args[0] != "GET" && !empty {
			body = cmd.InOrStdin()
		}
		r, err := run.sdk.Request(ctx, args[0], args[1], body, confirmation)
		if err != nil {
			return requestError(err)
		}
		defer r.Body.Close()
		data, err := io.ReadAll(r.Body)
		if err != nil {
			return errResult
		}
		return respond(out, r, data)
	}}
	request.Flags().BoolVar(&empty, "no-body", false, "submit a bodyless mutation without reading stdin")
	confirmFlag(request, &confirmation)
	root.AddCommand(request)
}
