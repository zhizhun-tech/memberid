package oidcprovider

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const (
	logoutLifetime = 2 * time.Minute
	logoutTimeout  = 5 * time.Second
	logoutAttempts = 4
)

// The issuer uses the same keys for Logout Tokens and ID Tokens. Apply
// explicit typing to both the authorization and end-session hint verifiers.
type idTokenHintKeys struct{ *op.OpenIDKeySet }

func (keys idTokenHintKeys) VerifySignature(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	if len(jws.Signatures) != 1 || jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType] != "JWT" {
		return nil, errors.New("expected an ID Token")
	}
	return keys.OpenIDKeySet.VerifySignature(ctx, jws)
}

type logoutDelivery struct {
	clientID, subject, sid, id string
	uri, destinationHash       string
	loggedOut                  time.Time
	attempt                    int
}

func (d logoutDelivery) token(configuration *config.Loaded) (string, error) {
	options := new(jose.SignerOptions).WithType("logout+jwt").WithHeader("kid", configuration.KeyID)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: configuration.SigningKey}, options)
	if err != nil {
		return "", err
	}
	claims := oidc.NewLogoutTokenClaims(configuration.Issuer, d.subject, oidc.Audience{d.clientID}, d.loggedOut.Add(logoutLifetime), d.id, d.sid, 0)
	claims.IssuedAt = oidc.FromTime(d.loggedOut)
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// IsGlobalUnicast also admits special-use networks. Limit IPv6 to ordinary
// global unicast allocations and exclude transition and documentation ranges.
var excludedLogoutNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

// Check the numeric socket destination after DNS resolution, before connect.
// No proxy, redirects, shared connections or separate lookup followed by redial.
type logoutPolicy func(context.Context, string, netip.AddrPort) (bool, error)

var errLogoutDenied = errors.New("logout destination denied")
var errLogoutPolicy = errors.New("logout policy unavailable")

func checkLogoutAddress(ctx context.Context, policy logoutPolicy, hostname, address string) error {
	target, err := netip.ParseAddrPort(address)
	ip := target.Addr().Unmap()
	if err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" || target.Port() == 0 ||
		ip == netip.MustParseAddr("168.63.129.16") || netip.MustParsePrefix("fd00:ec2::/64").Contains(ip) {
		return errLogoutDenied
	}
	if ip.IsPrivate() {
		if policy == nil {
			return errLogoutDenied
		}
		allowed, err := policy(ctx, hostname, netip.AddrPortFrom(ip, target.Port()))
		if err != nil {
			return errLogoutPolicy
		}
		if !allowed {
			return errLogoutDenied
		}
		return nil
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return errLogoutDenied
	}
	for _, network := range excludedLogoutNetworks {
		if network.Contains(ip) {
			return errLogoutDenied
		}
	}
	return nil
}

func logoutClient(policy logoutPolicy) *http.Client {
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, errLogoutDenied
		}
		ctx, cancel := context.WithTimeout(ctx, logoutTimeout)
		defer cancel()
		dialer := net.Dialer{ControlContext: func(ctx context.Context, _, socket string, _ syscall.RawConn) error {
			return checkLogoutAddress(ctx, policy, host, socket)
		}}
		return dialer.DialContext(ctx, network, address)
	}
	return &http.Client{
		Transport:     &http.Transport{DialContext: dial, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       logoutTimeout,
	}
}

func (d logoutDelivery) send(ctx context.Context, client *http.Client, configuration *config.Loaded, now time.Time) (reason string, retry bool, status int) {
	if d.attempt > logoutAttempts || !now.Add(logoutTimeout).Before(d.loggedOut.Add(logoutLifetime)) {
		return "expired", false, 0
	}
	if !identity.ValidBackchannelLogoutURI(d.uri) || config.SecretHash(d.uri) != d.destinationHash {
		return "registrationChanged", false, 0
	}
	token, err := d.token(configuration)
	if err != nil {
		return "signing", false, 0
	}
	body := url.Values{"logout_token": {token}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.uri, strings.NewReader(body))
	if err != nil {
		return "destination", false, 0
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errLogoutDenied) {
			return "policyDenied", true, 0
		}
		if errors.Is(err, errLogoutPolicy) {
			return "policyUnavailable", true, 0
		}
		return "transport", true, 0
	}
	resp.Body.Close()
	status = resp.StatusCode
	if status == http.StatusOK || status == http.StatusNoContent {
		return "", false, status
	}
	return "response", status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500 && status < 600, status
}

// Lease work in one statement. A crashed worker leaves a bounded retry with
// the same jti. No database lock or pooled connection spans an HTTP request.
func (service *Service) claimLogouts(ctx context.Context, limit int) ([]logoutDelivery, error) {
	rows, err := service.store.Database().Query(ctx, `WITH due AS (
		SELECT sid FROM oidc_logout_sessions WHERE next_attempt_at <= $1
		ORDER BY next_attempt_at,sid LIMIT $2 FOR UPDATE SKIP LOCKED
	)
	UPDATE oidc_logout_sessions l SET attempts=attempts+1,next_attempt_at=$1 + interval '15 seconds'
	FROM due,oidc_clients c WHERE l.sid=due.sid AND c.client_id=l.client_id
	RETURNING l.client_id,l.subject,l.sid,l.logout_id,l.logged_out_at,l.attempts,l.destination_hash,
		CASE WHEN c.enabled THEN coalesce(c.registration->>'backchannel_logout_uri','') ELSE '' END`, service.now(), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (logoutDelivery, error) {
		var d logoutDelivery
		err := row.Scan(identity.ScanKey[identity.OIDCApplication](&d.clientID), &d.subject, &d.sid, &d.id, &d.loggedOut, &d.attempt, &d.destinationHash, &d.uri)
		return d, err
	})
}

func (service *Service) deliverLogout(ctx context.Context, client *http.Client, d logoutDelivery) {
	reason, retry, status := d.send(ctx, client, service.configuration, service.now())
	retry = retry && d.attempt < logoutAttempts
	if reason != "" {
		message := "Back-channel logout delivery failed"
		switch {
		case reason == "policyDenied":
			message += ": check the destination policy against issuer DNS, hostname, port and gateway address"
		case reason == "transport":
			message += ": check issuer DNS, gateway reachability and certificate trust"
		case status == http.StatusNotFound:
			message += ": check the registered path, POST routing and receiver setting"
		}
		slog.Warn(message, "clientId", d.clientID, "attempt", d.attempt, "retry", retry, "reason", reason, "status", status)
	}
	var err error
	if retry {
		delay := [...]time.Duration{0, 5 * time.Second, 15 * time.Second, 45 * time.Second}[d.attempt]
		_, err = service.store.Database().Exec(ctx, "UPDATE oidc_logout_sessions SET next_attempt_at=$3 WHERE sid=$1 AND attempts=$2", identity.ParseRuntimeUUID(d.sid), d.attempt, service.now().Add(delay))
	} else {
		_, err = service.store.Database().Exec(ctx, "DELETE FROM oidc_logout_sessions WHERE sid=$1 AND attempts=$2", identity.ParseRuntimeUUID(d.sid), d.attempt)
	}
	if err != nil && ctx.Err() == nil {
		slog.Warn("Back-channel logout acknowledgement unavailable", "clientId", d.clientID)
	}
}

func (service *Service) RunBackchannelLogout(ctx context.Context) {
	service.runBackchannelLogout(ctx, logoutClient(service.store.AllowsPrivateLogout))
}

func (service *Service) runBackchannelLogout(ctx context.Context, client *http.Client) {
	const parallelism = 4
	var workers sync.WaitGroup
	defer workers.Wait()
	active := make(chan struct{}, parallelism)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			free := cap(active) - len(active)
			if free == 0 {
				continue
			}
			batch, err := service.claimLogouts(ctx, free)
			if err != nil && ctx.Err() == nil {
				slog.Warn("Back-channel logout queue unavailable")
			}
			for _, delivery := range batch {
				active <- struct{}{}
				workers.Go(func() {
					defer func() { <-active }()
					service.deliverLogout(ctx, client, delivery)
				})
			}
		}
	}
}
