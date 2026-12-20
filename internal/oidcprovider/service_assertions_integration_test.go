//go:build integration

package oidcprovider

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type testServiceKey struct {
	private    *ecdsa.PrivateKey
	public, id string
}

func makeServiceKey(t *testing.T) testServiceKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return testServiceKey{private: key, public: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

func (k testServiceKey) assertion(t *testing.T, client, issuer string, changes map[string]any, remote bool) string {
	t.Helper()
	options := new(jose.SignerOptions).WithType("client-authentication+jwt").WithHeader("kid", k.id)
	if remote {
		options.WithHeader("jku", "https://keys.example.test/")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.private}, options)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": client, "sub": client, "aud": issuer, "jti": newID(), "iat": now, "exp": now + 90}
	for name, v := range changes {
		if v == nil {
			delete(claims, name)
		} else {
			claims[name] = v
		}
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertionForm(client, assertion, org, resource, scope string) url.Values {
	return url.Values{"client_id": {client}, "client_assertion_type": {assertionType}, "client_assertion": {assertion}, "grant_type": {"client_credentials"}, "memberid_organization": {org}, "scope": {scope}, "resource": {resource}}
}

func (a *applicationAPI) changeKey(m identity.Member, path, action string, key *testServiceKey, minutes, status int) map[string]any {
	a.t.Helper()
	before := a.request(m, "GET", path, "", 200)
	payload := map[string]any{"expectedReview": before["review"], "operation": action}
	if action == "register" || action == "stage" {
		payload["publicKey"] = key.public
	} else {
		payload["keyId"] = key.id
	}
	if minutes != 0 {
		payload["overlapMinutes"] = minutes
	}
	data, _ := json.Marshal(payload)
	result := a.request(m, "POST", path, string(data), status)
	if status == 200 {
		a.request(m, "POST", path, string(data), 409)
		if action == "register" || action == "stage" {
			keys := result["keys"].([]any)
			latest := keys[len(keys)-1].(map[string]any)
			_, fingerprint, err := identity.ServicePublicKey(key.public)
			if err != nil || latest["fingerprint"] != fingerprint || latest["status"] != "active" || result["method"] != "private_key_jwt" {
				a.t.Fatal("incorrect key metadata")
			}
			key.id = latest["id"].(string)
		}
	}
	return result
}

func TestServiceAssertions(t *testing.T) {
	a := newApplicationAPI(t)
	org := a.owner.OrganizationID
	base := appRoot + org
	client, secret := a.serviceApplication()
	sibling, _ := a.serviceApplication()
	path := base + "/oidc-applications/" + client + "/service-keys"
	issuer := a.fixture.server.URL
	management := issuer + identity.ManagementResourcePath
	initial := a.request(a.owner, "GET", path, "", 200)
	a.request(a.consumer, "GET", path, "", 403)
	a.request(a.owner, "PUT", base+"/application-identities/"+client+"/administrator", `{"enabled":true}`, 200)
	a.applicationToken(basicCredential(client, secret), org, 200)
	first, next, final := makeServiceKey(t), makeServiceKey(t), makeServiceKey(t)
	a.request(a.owner, "POST", path, fmt.Sprintf(`{"expectedReview":%q,"operation":"register","publicKey":%q}`, initial["review"], first.public), 409)
	bad := testServiceKey{public: "invalid public key"}
	a.changeKey(a.owner, path, "register", &bad, 0, 400)
	private, err := x509.MarshalPKCS8PrivateKey(first.private)
	if err != nil {
		t.Fatal(err)
	}
	bad.public = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	a.changeKey(a.owner, path, "register", &bad, 0, 400)
	bad.public = first.public + next.public
	a.changeKey(a.owner, path, "register", &bad, 0, 400)
	state := a.changeKey(a.owner, path, "register", &first, 0, 200)
	if state["managementIdentities"] != float64(1) {
		t.Fatal("missing existing authority")
	}
	a.applicationToken(basicCredential(client, secret), org, 401)
	call := func(id, raw string) reply {
		return a.call(browserClient(), "POST", "/oauth/token", assertionForm(id, raw, org, management, identity.ManagementScope), nil)
	}
	token := func(k testServiceKey, status int) string {
		t.Helper()
		r := call(client, k.assertion(t, client, issuer, nil, false))
		a.status(r, status)
		if status != 200 {
			return ""
		}
		data := jsonObject(t, r)
		if data["refresh_token"] != nil || data["id_token"] != nil {
			t.Fatal("unexpected browser token")
		}
		return data["access_token"].(string)
	}
	token(first, 200)
	discovery := a.call(browserClient(), "GET", "/.well-known/openid-configuration", nil, nil)
	if strings.Count(discovery.body, "private_key_jwt") != 3 || strings.Count(discovery.body, "ES256") < 3 {
		t.Fatal("missing discovery")
	}
	raw := first.assertion(t, client, issuer, nil, false)
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- call(client, raw).status }()
	}
	one, two := <-results, <-results
	if !((one == 200 && two == 401) || (one == 401 && two == 200)) {
		t.Fatal("replay", one, two)
	}
	a.restartWithSigningKeyRollover()
	a.status(call(client, raw), 401)
	token(first, 200)
	now := time.Now().Unix()
	for _, change := range []map[string]any{
		{"aud": issuer + "/oauth/token"}, {"aud": []string{issuer, management}}, {"iss": sibling}, {"sub": sibling}, {"iat": now + 30},
		{"iat": now - 120, "exp": now - 1}, {"exp": now + 400}, {"nbf": now + 30}, {"jti": nil}, {"iat": nil}, {"iss": nil}, {"sub": nil}, {"exp": nil}, {"aud": nil},
	} {
		a.status(call(client, first.assertion(t, client, issuer, change, false)), 401)
	}
	a.status(call(client, first.assertion(t, client, issuer, nil, true)), 401)
	token(makeServiceKey(t), 401)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: mustP384Key(t)}, new(jose.SignerOptions).WithHeader("kid", first.id))
	if err != nil {
		t.Fatal(err)
	}
	invalid, err := jwt.Signed(signer).Claims(map[string]any{"iss": client, "sub": client, "aud": issuer, "jti": newID(), "iat": now, "exp": now + 60}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	a.status(call(client, invalid), 401)
	a.status(call(sibling, first.assertion(t, sibling, issuer, nil, false)), 401)
	wrong := next
	wrong.id = first.id
	token(wrong, 401)
	mixed := assertionForm(client, first.assertion(t, client, issuer, nil, false), org, management, identity.ManagementScope)
	a.status(a.call(browserClient(), "POST", "/oauth/token", mixed, map[string]string{"Authorization": basicCredential(client, secret)}), 400)
	a.changeKey(a.owner, path, "stage", &next, 61, 400)
	a.changeKey(a.owner, path, "stage", &next, 5, 200)
	token(first, 200)
	token(next, 200)
	a.changeKey(a.owner, path, "cancel", &next, 0, 200)
	token(next, 401)
	retained := token(first, 200)
	a.changeKey(a.owner, path, "stage", &final, 5, 200)
	active := token(final, 200)
	a.changeKey(a.owner, path, "retire", &first, 0, 200)
	token(first, 401)
	check := directoryRequests(t, a.fixture)
	check(retained, "GET", base+"/groups", "", 200)
	a.changeKey(a.owner, path, "compromise", &first, 0, 200)
	check(retained, "GET", base+"/groups", "", 401)
	check(active, "GET", base+"/groups", "", 200)
	token(final, 200)
	a.request(a.owner, "PATCH", base+"/oidc-applications/"+client, `{"expectedRevision":1,"enabled":false}`, 200)
	token(final, 401)
}

func mustP384Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAccountAssertionWithoutGrant(t *testing.T) {
	a := newApplicationAPI(t)
	org := a.consumer.OrganizationID
	account := a.accountFor(a.consumer, "Worker", "11111111-1111-4111-8111-111111111111")
	item := appRoot + org + "/service-accounts/" + account
	client := a.request(a.consumer, "PATCH", item, `{"expectedRevision":1,"clientAction":"register"}`, 200)["clientId"].(string)
	key := makeServiceKey(t)
	a.changeKey(a.consumer, item+"/service-keys", "register", &key, 0, 200)
	issuer := a.fixture.server.URL
	auth := func() reply {
		return a.call(browserClient(), "POST", "/oauth/token", assertionForm(client, key.assertion(t, client, issuer, nil, false), org, issuer+identity.ManagementResourcePath, identity.ManagementScope), nil)
	}
	r := auth()
	a.status(r, 400)
	if jsonObject(t, r)["error"] != "unauthorized_client" {
		t.Fatal("unexpected account authorization")
	}
	a.request(a.consumer, "PATCH", item, `{"expectedRevision":2,"status":"suspended"}`, 200)
	a.status(auth(), 401)
}
