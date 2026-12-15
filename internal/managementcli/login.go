// Package managementcli implements workstation management commands.
package managementcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"golang.org/x/oauth2"
)

type session struct {
	API         string    `json:"api"`
	AccessToken string    `json:"accessToken"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

func origin(raw string) bool {
	u, err := identity.ParseExactURL(raw, true)
	return err == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery
}

func privateClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func login(ctx context.Context, args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("remote login", flag.ContinueOnError)
	f.SetOutput(errOut)
	issuer := f.String("issuer", "", "MemberID issuer origin")
	api := f.String("api", "", "private management HTTPS origin")
	id := f.String("client-id", "", "protected management CLI client ID")
	file := f.String("session", "", "new session file in a private directory")
	fresh := f.Bool("fresh", false, "require fresh authentication for sensitive operations")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !origin(*issuer) || !origin(*api) || *file == "" || *id == "" {
		return errors.New("remote login requires --issuer, --api, --client-id and --session")
	}
	if _, err := os.Lstat(*file); !errors.Is(err, os.ErrNotExist) {
		return errors.New("choose a new session file in a private directory")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	host := listener.Addr().String()
	redirect := "http://" + host + "/memberid/callback"
	client := oauth2.Config{ClientID: *id, RedirectURL: redirect, Scopes: []string{"openid", identity.ManagementScope},
		Endpoint: oauth2.Endpoint{AuthURL: *issuer + "/oauth/authorize", TokenURL: *issuer + "/oauth/token", AuthStyle: oauth2.AuthStyleInParams}}
	state, verifier := config.RandomSecret(), oauth2.GenerateVerifier()
	target := oauth2.SetAuthURLParam("resource", *issuer+identity.ManagementResourcePath)
	options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), target}
	if *fresh {
		options = append(options, oauth2.SetAuthURLParam("prompt", "login"))
	}
	authURL := client.AuthCodeURL(state, options...)
	type callback struct {
		code   string
		denied bool
	}
	result := make(chan callback, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /memberid/callback", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		q := r.URL.Query()
		if r.Host != host || len(q["state"]) != 1 || q.Get("state") != state ||
			!(len(q["code"]) == 1 && q.Get("code") != "" && !q.Has("error") || len(q["error"]) == 1 && !q.Has("code")) {
			http.Error(w, "Invalid sign-in callback", http.StatusBadRequest)
			return
		}
		select {
		case result <- callback{q.Get("code"), q.Has("error")}:
			fmt.Fprintln(w, "Return to the MemberID CLI.")
		default:
			http.Error(w, "Sign-in already completed", http.StatusConflict)
		}
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(listener) }()
	defer server.Close()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	fmt.Fprintln(errOut, "Open this URL in a browser on this workstation:")
	fmt.Fprintln(errOut, authURL)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-serverDone:
		return err
	case answer := <-result:
		if answer.denied {
			return errors.New("sign-in was denied")
		}
		ctx = context.WithValue(ctx, oauth2.HTTPClient, privateClient())
		token, err := client.Exchange(ctx, answer.code, oauth2.VerifierOption(verifier), target)
		if err != nil || !token.Valid() || token.Type() != "Bearer" || token.Expiry.IsZero() {
			return errors.New("could not obtain a management access token")
		}
		s := session{*api, token.AccessToken, token.Expiry}
		if err := s.request(ctx, "GET", "/api/organizations", nil, io.Discard, ""); err != nil {
			return err
		}
		data, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if err := config.WriteExclusive(*file, data); err != nil {
			return err
		}
		fmt.Fprintln(out, "Signed in to", s.API, "until", s.ExpiresAt.UTC().Format(time.RFC3339))
		return nil
	}
}
