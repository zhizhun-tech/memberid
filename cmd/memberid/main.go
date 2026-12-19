package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/zhizhun-tech/memberid/internal/identityserver"
	"github.com/zhizhun-tech/memberid/internal/managementcli"
	"github.com/zhizhun-tech/memberid/internal/managementserver"
	"github.com/zhizhun-tech/memberid/internal/server"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "memberid:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: memberid <version|id|remote|serve|serve-management|serve-console|config|client|database|setup|organization|member|administrator|factor|grant|dingtalk|saml>")
	}
	switch args[0] {
	case "id":
		return convertID(args[1:], stdout)
	case "remote":
		return managementcli.Run(ctx, args[1:], os.Stdin, stdout, stderr)
	case "saml":
		return manageSAML(ctx, args[1:], stdout, stderr)
	case "serve-console":
		return serveConsole(ctx, args[1:], stdout, stderr)
	case "administrator":
		return manageAdministrator(ctx, args[1:], stdout, stderr)
	case "setup":
		return manageSetup(ctx, args[1:], stdout, stderr)
	case "dingtalk":
		return manageDingTalk(ctx, args[1:], stdout, stderr)
	case "grant":
		return manageGrant(ctx, args[1:], stdout, stderr)
	case "config", "client":
		return configure(ctx, args, stdout, stderr)
	case "database", "organization", "member", "factor":
		return manage(ctx, args, stdout, stderr)
	case "version":
		if len(args) != 1 {
			return errors.New("version takes no arguments")
		}
		fmt.Fprintln(stdout, "MemberID", version)
		return nil
	case "serve-management":
		return server.Run(ctx, "serve-management", "127.0.0.1:8081", managementserver.OpenLegacy, args[1:], stdout, stderr)
	case "serve":
		flags := flag.NewFlagSet("serve", flag.ContinueOnError)
		flags.SetOutput(stderr)
		address := flags.String("listen", "127.0.0.1:8080", "HTTP listen address")
		directory := flags.String("directory", "", "protected installation directory for OIDC; omit for health-only mode")
		if err := flags.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("serve takes flags only")
		}
		httpServer := server.New()
		if *directory != "" {
			handler, closeStore, err := identityserver.OpenLegacy(ctx, *directory)
			if err != nil {
				return err
			}
			defer closeStore()
			httpServer.Handler = handler
		}
		return server.ServeHTTP(ctx, *address, httpServer, stdout)
	default:
		return fmt.Errorf("unknown command %q; use version or serve", args[0])
	}
}
