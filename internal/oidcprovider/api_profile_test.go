package oidcprovider

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// The API obtains this expectation from its own policy, not from the
// presented token. A production API must also check record-level access.
type apiOperation struct {
	use, org, subject, client, scope, source, original string
	service                                            apiServiceActor
}

func (op apiOperation) permits(c *apiAccessClaims) bool {
	var actor apiServiceActor
	if c.Service != nil {
		actor = *c.Service
	}
	source := ""
	if c.Actor != nil {
		source = c.Actor.Subject
	}
	return c.TokenUse == op.use && c.OrganizationID == op.org && c.Subject == op.subject && c.ClientID == op.client &&
		slices.Contains(strings.Split(c.Scope, " "), op.scope) && actor == op.service && source == op.source && c.OriginalClientID == op.original
}

// Only accept the authenticated verifier response to this exact token.
// Inactive, expired, missing or contradictory evidence denies the operation.
func (op apiOperation) online(response []byte, issuer string, resource identity.APIResource, now time.Time) bool {
	var info struct {
		Active   bool   `json:"active"`
		AuthTime *int64 `json:"auth_time"`
		apiAccessClaims
	}
	if !exactObject(response, []string{"active", "iss", "aud", "sub", "client_id", "org_id", "exp", "scope", "tokenUse", "act", "original_client_id", "service", "auth_time"}) ||
		json.Unmarshal(response, &info) != nil || !info.Active || issuer == "" || info.Issuer != issuer ||
		!resource.Enabled || !slices.Equal(info.Audience, []string{resource.ID}) || !now.Before(info.Expiration.AsTime()) {
		return false
	}
	// Legacy active responses omit tokenUse. They cannot carry a service.
	if info.TokenUse == "" && info.Service == nil {
		info.TokenUse = "access"
	}
	if info.AuthTime != nil && (info.TokenUse == "service" || *info.AuthTime <= 0 || *info.AuthTime > now.Unix()) {
		return false
	}
	if !info.validAPIActor(resource, op.service.Kind != "") || !op.permits(&info.apiAccessClaims) {
		return false
	}
	scopes := strings.Split(info.Scope, " ")
	for i, s := range scopes {
		if !info.permits(resource, s) || slices.Contains(scopes[:i], s) {
			return false
		}
	}
	return true
}

func TestServiceTokenContract(t *testing.T) {
	const (
		issuer    = "https://issuer.example.test"
		org       = "10000000-0000-4000-8000-000000000001"
		member    = "10000000-0000-4000-8000-000000000002"
		client    = "10000000-0000-4000-8000-000000000003"
		account   = "10000000-0000-4000-8000-000000000004"
		binding   = "10000000-0000-4000-8000-000000000005"
		source    = "10000000-0000-4000-8000-000000000006"
		original  = "10000000-0000-4000-8000-000000000007"
		second    = "10000000-0000-4000-8000-000000000008"
		alternate = "10000000-0000-4000-8000-000000000009"
	)
	r := identity.APIResource{ID: "20000000-0000-4000-8000-000000000001", ResourceURI: "https://reports.example.test", Enabled: true,
		Scopes: []identity.APIScope{{Name: "read", Mode: "both"}, {Name: "edit", Mode: "delegated"}, {Name: "publish", Mode: "application"}}}
	now := time.Unix(1800000000, 0)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "fixture", Use: "sig", Algorithm: string(jose.RS256)}
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}}
	sign := func(claims map[string]any, typ string) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, new(jose.SignerOptions).WithType(jose.ContentType(typ)).WithHeader("kid", public.KeyID))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	marshal := func(data any) []byte {
		t.Helper()
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	scope := "read"
	hosted := apiServiceActor{Kind: "serviceAccount", Subject: account, BindingID: binding}
	plain := apiOperation{use: "access", org: org, subject: member, client: client, scope: scope}
	job := apiOperation{use: "service", org: org, subject: account, client: client, scope: scope, service: hosted}
	worker := apiOperation{use: "delegated", org: org, subject: member, client: client, scope: scope, service: hosted, source: source, original: original}
	other := worker
	other.service.Subject, other.service.BindingID = second, alternate
	app := job
	app.subject, app.service = second, apiServiceActor{Kind: "applicationIdentity", Subject: second}
	direct := job
	direct.service.BindingID = ""
	legacy := worker
	legacy.use, legacy.service = "access", apiServiceActor{}
	fixture := func(op apiOperation) map[string]any {
		fields := map[string]any{"iss": issuer, "aud": []string{r.ID}, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": newID(),
			"tokenUse": op.use, "sub": op.subject, "org_id": org, "client_id": client, "scope": scope}
		if op.service.Kind != "" {
			fields["service"] = op.service
		}
		if op.source != "" {
			fields["act"] = map[string]string{"iss": issuer, "sub": op.source}
			fields["original_client_id"] = op.original
		}
		return fields
	}
	for _, op := range []apiOperation{plain, job, direct, app, worker, other, legacy} {
		raw := sign(fixture(op), "at+jwt")
		c, err := verifyAPIProfile(raw, issuer, keys, r, now, true)
		if err != nil || !op.permits(c) {
			t.Fatalf("profile %s %s: %v", op.use, op.subject, err)
		}
		if _, err := verifyAPIJWT(raw, issuer, keys, r, now); (err == nil) != (op.use == "access") {
			t.Fatal("legacy compatibility", op.use, err)
		}
		active := apiIntrospection(c, false, 0)
		if !op.online(marshal(active), issuer, r, now) || op.online([]byte(`{"active":false}`), issuer, r, now) || op.online(marshal(active), issuer, r, now.Add(time.Minute)) {
			t.Fatal("online decision", op.use)
		}
		if _, err := verifyAPIProfile(raw, issuer, keys, r, now.Add(time.Minute), true); err == nil {
			t.Fatal("expired token")
		}
		if op == job {
			if _, ok := apiIntrospection(c, true, now.Unix())["auth_time"]; ok {
				t.Fatal("autonomous authentication fabricated Member presence")
			}
		}
		if op == worker {
			if other.permits(c) || other.online(marshal(active), issuer, r, now) || plain.permits(c) || job.permits(c) {
				t.Fatal("actor substitution")
			}
			for _, field := range []string{"service", "act", "original_client_id", "tokenUse"} {
				missing := maps.Clone(active)
				delete(missing, field)
				if op.online(marshal(missing), issuer, r, now) {
					t.Fatal("incomplete provenance", field)
				}
			}
			for _, change := range []func(*apiOperation){func(x *apiOperation) { x.org = alternate }, func(x *apiOperation) { x.client = alternate }, func(x *apiOperation) { x.scope = "edit" }} {
				wrong := worker
				change(&wrong)
				if wrong.permits(c) || wrong.online(marshal(active), issuer, r, now) {
					t.Fatal("incorrect recipient or scope")
				}
			}
		}
	}
	// The same resource accepts tokens issued on either side of an upgrade.
	for _, test := range []struct {
		op      apiOperation
		seconds int64
	}{{job, 600}, {job, 3600}, {worker, 120}, {worker, 300}, {legacy, 120}, {legacy, 300}} {
		fields := fixture(test.op)
		expiry := now.Add(time.Duration(test.seconds) * time.Second)
		fields["exp"] = expiry.Unix()
		at := expiry.Add(-time.Second)
		c, err := verifyAPIProfile(sign(fields, "at+jwt"), issuer, keys, r, at, true)
		if err != nil || !test.op.permits(c) || !test.op.online(marshal(apiIntrospection(c, false, 0)), issuer, r, at) {
			t.Fatalf("%s rejected with one second left of %d", test.op.use, test.seconds)
		}
	}
	reject := func(fields map[string]any, typ string) {
		t.Helper()
		if _, err := verifyAPIProfile(sign(fields, typ), issuer, keys, r, now, true); err == nil {
			t.Fatal("unexpected service profile", fields)
		}
	}
	reject(fixture(job), "JWT")
	for _, op := range []apiOperation{plain, job, direct, app, worker, legacy} {
		previous := fixture(op)
		previous["aud"], previous["scope"] = []string{r.ResourceURI}, r.ScopeToken("read")
		reject(previous, "at+jwt")
		previous["scope"] = "read"
		reject(previous, "at+jwt")
	}
	for _, name := range []string{"service", "original_client_id", "act", "tokenUse", "client_id", "sub", "org_id", "iss"} {
		missing := fixture(worker)
		delete(missing, name)
		reject(missing, "at+jwt")
	}
	for name, value := range map[string]any{"tokenUse": "access", "act": map[string]string{"iss": issuer, "sub": source}, "sub": member,
		"scope": "edit", "auth_time": now.Unix(), "groups": []string{second}, "sid": second, "email": "test@example.test",
		"service": apiServiceActor{Kind: "unknown", Subject: account}, "original_client_id": original, "client_id": account} {
		wrong := fixture(job)
		wrong[name] = value
		reject(wrong, "at+jwt")
	}
	for name, value := range map[string]any{"scope": "publish", "tokenUse": "unknown", "sub": account, "exp": now.Add(301 * time.Second).Unix(),
		"act": map[string]any{"iss": issuer, "sub": source, "act": map[string]string{"sub": client}}, "service": apiServiceActor{Kind: "applicationIdentity", Subject: account, BindingID: binding}} {
		wrong := fixture(worker)
		wrong[name] = value
		reject(wrong, "at+jwt")
	}
	if apiClaimShape([]byte(`{"service":null}`)) || apiClaimShape([]byte(`{"sub":"a","sub":"b"}`)) {
		t.Fatal("ambiguous token")
	}
}
