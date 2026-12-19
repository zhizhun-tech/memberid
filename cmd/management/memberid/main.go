// The independent workstation executable builds alongside the transitional
// cmd/memberid launcher until the coordinated command switch.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/zhizhun-tech/memberid/internal/managementcli/workstation"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	cli := workstation.CLI{Version: version}
	code := cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
