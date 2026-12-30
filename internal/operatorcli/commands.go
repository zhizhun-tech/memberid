// Package operatorcli runs local commands with installation authority.
package operatorcli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
)

func Run(ctx context.Context, args []string, stdout, stderr io.Writer, version string) error {
	root := command(version)
	root.SetArgs(append([]string{}, args...))
	root.SetOut(stdout)
	root.SetErr(stderr)
	return root.ExecuteContext(ctx)
}

func command(version string) *cobra.Command {
	root := group("memberid-operator", "Operate a protected MemberID installation")
	root.SilenceErrors, root.SilenceUsage = true, true
	root.CompletionOptions.DisableDefaultCmd = true
	root.Version = version
	root.AddCommand(bffCommand(version))
	root.AddCommand(&cobra.Command{
		Use: "version", Short: "Print the MemberID version", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "MemberID", version)
			return err
		},
	})
	config := group("config", "Create and check installation settings and export public keys")
	clients := group("client", "Register clients and manage credentials and policy")
	database := group("database", "Initialize, check, upgrade and verify backups")
	setup := group("setup", "Inspect installation identities and recover root access")
	organizations := group("organization", "Create an organization")
	members := group("member", "Manage Members, credentials and bindings")
	factors := group("factor", "Inspect an authentication factor")
	admins := group("administrator", "Check and recover administrator assignments")
	grants := group("grant", "Inspect and revoke individual grants")
	feishu := group("feishu", "Reconcile a Feishu connection")
	dingTalk := group("dingtalk", "Manage DingTalk connections and system admission")
	saml := group("saml", "Manage SAML registrations, signing and NameIDs")
	ids := group("id", "Convert legacy identifiers offline")
	root.AddCommand(config, clients, database, setup, organizations, members, factors, admins, grants, dingTalk, feishu, saml, ids)

	operations(config, configure, "init check export-jwks")
	operations(clients, configure, "add show rotate-secret set-audience set-backchannel-logout")
	clients.AddCommand(registerClient(), inspectConsole())
	operations(database, manage, "init check application-id-plan upgrade-plan upgrade backup-check")
	database.AddCommand(directoryPreflight())
	plan := operation("id-migration-plan", manage)
	database.AddCommand(plan)
	operations(plan, manage, "create verify reconcile export verify-export stage-config verify-config")
	operations(setup, subcommands(manageSetup), "identities reset-password")
	operations(organizations, manage, "create")
	operations(members, manage, "create block unblock bind-factor set-password")
	email := group("email", "Manage a Member's email")
	members.AddCommand(email)
	operations(email, manage, "inspect set")
	operations(factors, manage, "inspect")
	operations(admins, subcommands(manageAdministrator), "status grant revoke")
	operations(grants, subcommands(manageGrant), "list inspect revoke")
	operations(feishu, subcommands(reconcileFeishu), "reconcile")
	operations(dingTalk, subcommands(manageDingTalk), "inspect configure sync reconcile allow-system-member cancel-system-member")
	sp := group("sp", "Manage service providers")
	signing := group("signing", "Inspect and activate signing material")
	nameID := group("nameid", "Manage persistent identifiers")
	saml.AddCommand(sp, signing, nameID)
	operations(sp, subcommands(manageSAML), "apply list inspect disable retire enable-use inspect-use configure-use withdraw-use")
	operations(signing, subcommands(manageSAML), "inspect export-certificate activate")
	operations(nameID, subcommands(manageSAML), "inspect allocate provision")
	operations(ids, func(_ context.Context, args []string, out, _ io.Writer) error {
		return convertID(args[1:], out)
	}, "encode decode")
	return root
}

func group(name, description string) *cobra.Command {
	return &cobra.Command{
		Use: name, Short: description, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("a subcommand is required, see %s --help", cmd.CommandPath())
		},
	}
}

type handler func(context.Context, []string, io.Writer, io.Writer) error

func subcommands(run handler) handler {
	return func(ctx context.Context, args []string, stdout, stderr io.Writer) error {
		return run(ctx, args[1:], stdout, stderr)
	}
}

func operations(parent *cobra.Command, run handler, names string) {
	for name := range strings.FieldsSeq(names) {
		parent.AddCommand(operation(name, run))
	}
}

// Keep each operation's existing parser for repeated flags, positional IDs
// and protected file inputs. Cobra owns command selection and group help.
func operation(name string, run handler) *cobra.Command {
	return &cobra.Command{
		Use: name, DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.HasSubCommands() && len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
				return cmd.Help()
			}
			path := strings.Fields(cmd.CommandPath())[1:]
			err := run(cmd.Context(), append(path, args...), cmd.OutOrStdout(), cmd.ErrOrStderr())
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		},
	}
}
