// Command web-session runs a single-process HTTPS relying party on loopback.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"golang.org/x/oauth2"
)

type settings struct {
	Issuer         string `json:"issuer"`
	Origin         string `json:"origin"`
	OrganizationID string `json:"organizationId"`
	Publisher      string `json:"publisher"`
	ClientID       string `json:"clientId"`
	ClientSecret   string `json:"clientSecret"`
	ResourceID     string `json:"resourceId"`
	VerifierID     string `json:"verifierId"`
	VerifierSecret string `json:"verifierSecret"`
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: web-session PRIVATE_DIRECTORY")
	}
	file := func(name string) string { return filepath.Join(os.Args[1], name) }
	raw, err := os.ReadFile(file("config.json"))
	var cfg settings
	if err != nil || json.Unmarshal(raw, &cfg) != nil ||
		cfg.ClientID == "" || cfg.ClientSecret == "" || cfg.VerifierID == "" || cfg.VerifierSecret == "" ||
		cfg.ResourceID == "" || cfg.OrganizationID == "" || cfg.Publisher == "" {
		log.Fatal("check the registration in config.json")
	}
	ca, err := os.ReadFile(file("ca.pem"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		log.Fatal("check ca.pem")
	}
	u, err := localOrigin(cfg.Origin)
	if err != nil {
		log.Fatal(err)
	}
	httpClient, err := issuerClient(cfg.Issuer, u.Hostname(), roots)
	if err != nil {
		log.Fatal(err)
	}
	app, err := newApp(cfg, httpClient)
	if err != nil {
		log.Fatal("check the issuer and discovery endpoints")
	}
	server := http.Server{Addr: net.JoinHostPort("127.0.0.1", u.Port()), Handler: app, ReadHeaderTimeout: 5 * time.Second}
	log.Print("Open ", cfg.Origin, "/report")
	log.Fatal(server.ListenAndServeTLS(file("server.pem"), file("server-key.pem")))
}

func localOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || raw != "https://"+u.Host || !strings.HasSuffix(u.Hostname(), ".localhost") || u.Port() == "" {
		return nil, errors.New("set an HTTPS .localhost origin with a port")
	}
	return u, nil
}

func issuerClient(address, localHost string, roots *x509.CertPool) (*http.Client, error) {
	issuer, err := localOrigin(address)
	if err != nil || issuer.Hostname() == localHost {
		return nil, errors.New("invalid development issuer")
	}
	// Resolve .localhost on loopback even on systems without a DNS mapping.
	// Keep the original URL and TLS hostname for certificate verification.
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || host != issuer.Hostname() {
				return nil, errors.New("unexpected issuer host")
			}
			return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		},
	}
	return &http.Client{Transport: transport, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func newApp(cfg settings, httpClient *http.Client) (*app, error) {
	d, err := client.Discover(context.Background(), cfg.Issuer, httpClient)
	if err != nil {
		return nil, err
	}
	for _, endpoint := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.IntrospectionEndpoint, d.RevocationEndpoint, d.JwksURI} {
		if !strings.HasPrefix(endpoint, cfg.Issuer+"/") {
			return nil, errors.New("unexpected endpoint")
		}
	}
	return &app{
		cfg: cfg, now: time.Now,
		sessions: make(map[string]*session), logins: make(map[string]login),
		provider: provider{
			http: httpClient, keys: rp.NewRemoteKeySet(httpClient, d.JwksURI), discovery: d,
			oauth: oauth2.Config{
				ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.Origin + "/callback",
				Endpoint: oauth2.Endpoint{AuthURL: d.AuthorizationEndpoint, TokenURL: d.TokenEndpoint, AuthStyle: oauth2.AuthStyleInHeader},
				Scopes:   []string{"openid", "offline_access", cfg.ResourceID + "/publish"},
			},
		},
	}, nil
}
