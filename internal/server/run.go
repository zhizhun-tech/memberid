package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type OpenHandler func(context.Context, string) (http.Handler, func(), error)

func Main(name, version, address string, open OpenHandler) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Fprintln(os.Stdout, "MemberID", version)
		return
	}
	if err := Run(ctx, name, address, open, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, name+":", err)
		os.Exit(1)
	}
}

func Run(ctx context.Context, name, defaultAddress string, open OpenHandler, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	directory := flags.String("directory", "", "protected service configuration directory")
	address := flags.String("listen", defaultAddress, "upstream HTTP listen address")
	private := flags.Bool("allow-private-listen", false, "explicitly allow an isolated private-network or container listener")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *directory == "" {
		return fmt.Errorf("%s requires --directory and takes flags only", name)
	}
	if err := listenAddress(*address, *private); err != nil {
		return err
	}
	handler, closeHandler, err := open(ctx, *directory)
	if err != nil {
		return err
	}
	defer closeHandler()
	httpServer := New()
	httpServer.Handler = handler
	return ServeHTTP(ctx, *address, httpServer, stdout)
}

func listenAddress(address string, allowPrivate bool) error {
	host, _, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() && !(allowPrivate && (ip.IsPrivate() || ip.IsUnspecified())) {
		return errors.New("use a literal loopback address; private or wildcard addresses require --allow-private-listen and network isolation")
	}
	return nil
}

// RestrictHosts uses the original authority preserved by the trusted proxy.
// Forwarded headers never select a service or change its issuer.
func RestrictHosts(next http.Handler, hosts ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, host := range hosts {
			if strings.EqualFold(r.Host, host) {
				next.ServeHTTP(w, r)
				return
			}
		}
		http.Error(w, "Unexpected host", http.StatusMisdirectedRequest)
	})
}

func ServeHTTP(ctx context.Context, address string, httpServer *http.Server, stdout io.Writer) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	finished := make(chan error, 1)
	go func() { finished <- httpServer.Serve(listener) }()
	fmt.Fprintln(stdout, "MemberID listening on", listener.Addr())
	select {
	case err := <-finished:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdown); err != nil {
			_ = httpServer.Close()
			return fmt.Errorf("shutdown: %w", err)
		}
		return nil
	}
}
