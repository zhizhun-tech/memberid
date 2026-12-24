package workstation

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"slices"
	"sync/atomic"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"

	"github.com/zhizhun-tech/memberid/internal/managementsdk"
)

const callbackPath = "/memberid/callback"

func openBrowser(address string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", address)
	case "darwin":
		cmd = exec.Command("open", address)
	default:
		cmd = exec.Command("xdg-open", address)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// A public registration has no client credential. Pin the endpoints before
// sending a code, verifier or nonce, including when discovery is redirected.
type discovery struct {
	oidc.DiscoveryConfiguration
	CLILoginMinutes int `json:"memberid_cli_login_timeout_minutes"`
}

func discover(ctx context.Context, h *http.Client, issuer string) (discovery, error) {
	// Older issuers omit this optional installation setting.
	d := discovery{CLILoginMinutes: 30}
	req, err := http.NewRequestWithContext(ctx, "GET", issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return d, errProfile
	}
	res, err := h.Do(req)
	if err != nil {
		return d, errors.New("could not reach the issuer")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&d) != nil ||
		d.CLILoginMinutes < 1 || d.CLILoginMinutes > 60 || d.Issuer != issuer || d.AuthorizationEndpoint != issuer+"/oauth/authorize" || d.TokenEndpoint != issuer+"/oauth/token" ||
		d.JwksURI != issuer+"/.well-known/jwks.json" || !slices.Contains(d.TokenEndpointAuthMethodsSupported, oidc.AuthMethodNone) {
		return d, errors.New("issuer discovery does not match the public workstation profile")
	}
	return d, nil
}

func callback(host, issuer, state string, result chan<- string) http.Handler {
	var used atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || r.Method != "GET" || r.Host != host || r.URL.IsAbs() || r.URL.EscapedPath() != callbackPath ||
			len(q["state"]) != 1 || q.Get("state") != state ||
			q.Has("iss") && (len(q["iss"]) != 1 || q.Get("iss") != issuer) ||
			!(len(q["code"]) == 1 && q.Get("code") != "" && !q.Has("error") || len(q["error"]) == 1 && !q.Has("code")) {
			http.Error(w, "Invalid sign-in callback. Use the latest sign-in link from the MemberID CLI.", http.StatusBadRequest)
			return
		}
		if !used.CompareAndSwap(false, true) {
			http.Error(w, "This response was already received. Check the original terminal.", http.StatusConflict)
			return
		}
		if q.Has("error") {
			fmt.Fprintln(w, "Sign-in was not approved. Return to the original terminal to try again.")
		} else {
			fmt.Fprintln(w, "Response received. Check the original terminal for the MemberID CLI sign-in result.")
		}
		result <- q.Get("code")
	})
}

func (cli CLI) login(ctx context.Context, s session, fresh, manual bool, errOut io.Writer) (session, error) {
	if !origin(s.Issuer) || !origin(s.API) || !validID(s.ClientID) {
		return s, errors.New("login requires --issuer and --api HTTPS origins and a public --client-id")
	}
	started := time.Now()
	h := &http.Client{Timeout: 30 * time.Second,
		Transport:     &http.Transport{DialContext: managementsdk.DialContext, TLSClientConfig: &tls.Config{RootCAs: cli.RootCAs}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer h.CloseIdleConnections()
	d, err := discover(ctx, h, s.Issuer)
	if err != nil {
		return s, err
	}
	ctx, cancel := context.WithDeadline(ctx, started.Add(time.Duration(d.CLILoginMinutes)*time.Minute))
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return s, errors.New("could not open a loopback port")
	}
	defer listener.Close()
	host := listener.Addr().String()
	client := oauth2.Config{ClientID: s.ClientID, RedirectURL: "http://" + host + callbackPath,
		Scopes:   []string{"openid", "memberid.management"},
		Endpoint: oauth2.Endpoint{AuthURL: d.AuthorizationEndpoint, TokenURL: d.TokenEndpoint, AuthStyle: oauth2.AuthStyleInParams}}
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	target := oauth2.SetAuthURLParam("resource", s.Issuer+"/management")
	options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), target, oauth2.SetAuthURLParam("nonce", nonce)}
	if fresh {
		options = append(options, oauth2.SetAuthURLParam("prompt", "login"))
	} else {
		options = append(options, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	result := make(chan string, 1)
	server := &http.Server{Handler: callback(host, s.Issuer, state, result), ReadHeaderTimeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer server.Close()
	address := client.AuthCodeURL(state, options...)
	open := cli.OpenBrowser
	if open == nil {
		open = openBrowser
	}
	if manual || open(address) != nil {
		fmt.Fprintln(errOut, "Open this address in a browser on this workstation:")
		fmt.Fprintln(errOut, address)
	}
	var code string
	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return s, errors.New("sign-in timed out. Run memberid login again to get a new link")
		}
		return s, errors.New("sign-in cancelled")
	case <-done:
		return s, errors.New("loopback listener stopped")
	case code = <-result:
		_ = server.Shutdown(ctx)
		if code == "" {
			return s, errors.New("sign-in denied")
		}
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, h)
	token, err := client.Exchange(ctx, code, oauth2.VerifierOption(verifier), target)
	if err != nil || !token.Valid() || token.Type() != "Bearer" || token.Expiry.IsZero() ||
		time.Until(token.Expiry) > 10*time.Minute || token.RefreshToken != "" {
		return s, errors.New("could not obtain a short-lived access token. Run memberid login again")
	}
	idToken, _ := token.Extra("id_token").(string)
	keys := rp.NewRemoteKeySet(h, d.JwksURI)
	verify := rp.NewIDTokenVerifier(s.Issuer, s.ClientID, keys, rp.WithSupportedSigningAlgorithms("RS256"), rp.WithNonce(func(context.Context) string { return nonce }))
	claims, err := rp.VerifyTokens[*oidc.IDTokenClaims](ctx, token.AccessToken, idToken, verify)
	if err != nil || !validID(claims.Subject) {
		return s, errors.New("could not verify the sign-in response")
	}
	if s.MemberID != "" && claims.Subject != s.MemberID {
		return s, errors.New("signed in as a different Member, original account unchanged. Run memberid login again and select the saved Member")
	}
	s.AccessToken, s.ExpiresAt = token.AccessToken, token.Expiry.UTC()
	sdk, err := cli.client(s)
	if err != nil {
		return s, err
	}
	me, err := sdk.GetCurrentAdministratorWithResponse(ctx, nil)
	if err != nil {
		return s, requestError(err)
	}
	actor := me.JSON200
	if actor == nil || actor.MemberID != claims.Subject || !validID(actor.OrganizationID) ||
		s.OrganizationID != "" && s.OrganizationID != actor.OrganizationID || fresh && !actor.RecentlyAuthenticated {
		return s, errors.New("management identity or authentication time did not match sign-in")
	}
	s.MemberID, s.OrganizationID = actor.MemberID, actor.OrganizationID
	return s, nil
}
