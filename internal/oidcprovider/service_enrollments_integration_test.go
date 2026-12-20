//go:build integration

package oidcprovider

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

type installation struct {
	path, body, activation string
	key                    testServiceKey
	pending                map[string]any
}

func (a *applicationAPI) installation(m identity.Member, key testServiceKey, name, account string) installation {
	t := a.t
	t.Helper()
	id := newID()
	path := appRoot + m.OrganizationID + "/service-enrollments/" + id
	body := fmt.Sprintf(`{"operation":"prepare","displayName":%q,"publicKey":%q}`, name, key.public)
	if account != "" {
		body = fmt.Sprintf(`{"operation":"prepare","serviceAccountId":%q,"publicKey":%q}`, account, key.public)
	}
	pending := a.request(m, "POST", path, body, 200)
	_, fingerprint, err := identity.ServicePublicKey(key.public)
	if err != nil || pending["fingerprint"] != fingerprint || pending["administratorId"] != m.ID || pending["status"] != "pending" || pending["clientId"] != nil {
		t.Fatal("incorrect installation impact")
	}
	challenge := pending["challenge"].(string)
	prefix := "memberid-installation-v1." + m.OrganizationID + "." + id + "." + fingerprint + "."
	if !strings.HasPrefix(challenge, prefix) || len(challenge) != len(prefix)+43 {
		t.Fatal("incorrect installation binding")
	}
	digest := sha256.Sum256([]byte(challenge))
	sig, err := ecdsa.SignASN1(rand.Reader, key.private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	activation := fmt.Sprintf(`{"operation":"activate","expectedReview":%q,"fingerprint":%q,"proof":%q}`, pending["review"], fingerprint, base64.RawURLEncoding.EncodeToString(sig))
	if a.request(m, "GET", path, "", 200)["challenge"] != nil {
		t.Fatal("challenge replayed")
	}
	return installation{path, body, activation, key, pending}
}

func TestInstallationEnrollment(t *testing.T) {
	a := newApplicationAPI(t)
	m := a.consumer
	org := m.OrganizationID
	first := a.installation(m, makeServiceKey(t), "Scanner", "")
	second := a.installation(m, makeServiceKey(t), "Scanner", "")
	a.request(a.owner, "GET", first.path, "", 403)
	a.request(a.platform, "POST", first.path, first.activation, 403)
	a.request(m, "POST", first.path, first.body, 409)
	a.raceManagement(m, "POST", first.path, first.activation, first.activation)
	// Simulate an interrupted delivery. Inspect the receipt, never retry by
	// silently issuing another invitation for the same key.
	x := a.request(m, "GET", first.path, "", 200)
	a.request(m, "POST", first.path, first.activation, 409)
	a.request(m, "POST", appRoot+org+"/service-enrollments/"+newID(), first.body, 409)
	y := a.request(m, "POST", second.path, second.activation, 200)
	for _, field := range []string{"serviceAccountId", "clientId", "keyId", "fingerprint"} {
		if x[field] == nil || y[field] == nil || x[field] == y[field] {
			t.Fatal("shared installation", field)
		}
	}
	if x["challenge"] != nil || y["challenge"] != nil || x["status"] != "activated" {
		t.Fatal("unsafe receipt")
	}
	first.key.id = x["keyId"].(string)
	second.key.id = y["keyId"].(string)
	issuer := a.fixture.server.URL
	check := func(key testServiceKey, r map[string]any, status int) {
		t.Helper()
		client := r["clientId"].(string)
		response := a.call(browserClient(), "POST", "/oauth/token", assertionForm(client, key.assertion(t, client, issuer, nil, false), org, issuer+identity.ManagementResourcePath, identity.ManagementScope), nil)
		a.status(response, status)
		if status == 400 && jsonObject(t, response)["error"] != "unauthorized_client" {
			t.Fatal("enrollment granted access")
		}
	}
	check(first.key, x, 400)
	check(first.key, y, 401)
	check(second.key, y, 400)
	item := appRoot + org + "/service-accounts/" + x["serviceAccountId"].(string)
	a.request(m, "PATCH", item, `{"expectedRevision":2,"status":"retired"}`, 200)
	check(first.key, x, 401)
	check(second.key, y, 400)
}

func TestInstallationEnrollmentLimits(t *testing.T) {
	a := newApplicationAPI(t)
	m := a.consumer
	org := m.OrganizationID
	key := makeServiceKey(t)
	x := a.installation(m, key, "First", "")
	cancel := fmt.Sprintf(`{"operation":"cancel","expectedReview":%q}`, x.pending["review"])
	a.request(m, "POST", x.path, cancel, 200)
	a.request(m, "POST", x.path, x.activation, 409)
	x = a.installation(m, key, "Retry", "")
	y := a.installation(m, makeServiceKey(t), "Different key", "")
	wrong := strings.Replace(y.activation, y.pending["review"].(string), x.pending["review"].(string), 1)
	wrong = strings.Replace(wrong, y.pending["fingerprint"].(string), x.pending["fingerprint"].(string), 1)
	for range 5 {
		a.request(m, "POST", x.path, wrong, 400)
	}
	if a.request(m, "GET", x.path, "", 200)["status"] != "locked" {
		t.Fatal("attempt limit")
	}
	a.request(m, "POST", x.path, x.activation, 409)
	z := a.installation(m, key, "Left", "")
	duplicate := a.installation(m, key, "Right", "")
	a.request(m, "POST", z.path, z.activation, 200)
	a.request(m, "POST", duplicate.path, duplicate.activation, 409)
	if len(a.request(m, "GET", appRoot+org+"/service-accounts", "", 200)["items"].([]any)) != 1 {
		t.Fatal("orphan installation")
	}
	existing := a.accountFor(m, "Assistant", "11111111-1111-4111-8111-111111111111")
	host, _ := a.serviceApplication()
	a.trust(m, host, existing, true)
	api := a.catalog()
	a.approveService(a.owner, m, host, api, "read")
	a.decideService(m, existing, api, "subject", "read")
	old := a.installation(m, y.key, "", existing)
	if len(old.pending["permissions"].([]any)) != 1 {
		t.Fatal("missing existing authority")
	}
	a.decideService(m, existing, api, "subject")
	a.request(m, "POST", old.path, old.activation, 409)
	fresh := a.installation(m, y.key, "", existing)
	activated := a.request(m, "POST", fresh.path, fresh.activation, 200)
	if activated["serviceAccountId"] != existing {
		t.Fatal("wrong installation subject")
	}
	a.request(m, "POST", y.path, y.activation, 409)
	a.request(m, "POST", appRoot+org+"/service-enrollments/"+newID(), fmt.Sprintf(`{"operation":"prepare","serviceAccountId":%q,"publicKey":%q}`, existing, makeServiceKey(t).public), 409)
}
