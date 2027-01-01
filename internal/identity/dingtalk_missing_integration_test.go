//go:build integration

package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

type departureTransport func(*http.Request) (*http.Response, error)

func (f departureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Exercise the real provider client and periodic worker, with only HTTP stubbed.
func TestDingTalkMissedDeparture(t *testing.T) {
	ctx := t.Context()
	store, apps, _, app := verifierFixture(t)
	sampleBindings(t, store, app.OrganizationID, app.ProviderID, "dingtalk", 3)
	last := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
	if _, err := store.pool.Exec(ctx, "UPDATE member_auth_factor_bindings SET employment_confirmed_at=$1 WHERE provider_id=$2", last, app.ProviderID); err != nil {
		t.Fatal(err)
	}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	var history string
	denied := false
	http.DefaultTransport = departureTransport(func(r *http.Request) (*http.Response, error) {
		var body string
		status := http.StatusOK
		switch r.URL.Path {
		case "/v1.0/oauth2/example-corp/token":
			body = `{"access_token":"synthetic","expires_in":7200}`
		case "/topapi/user/getbyunionid":
			var req struct {
				Union string `json:"unionid"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				return nil, err
			}
			body = `{"errcode":60121,"errmsg":"not found"}`
			if req.Union == "sample-3" {
				body = `{"errcode":0,"result":{"userid":"sample-3","contact_type":0}}`
			}
		case "/topapi/v2/user/get":
			body = `{"errcode":0,"result":{"userid":"sample-3","unionid":"sample-3"}}`
		case "/v1.0/contact/empLeaveRecords":
			body = history
			if denied {
				status = http.StatusForbidden
				body = `{"code":"Forbidden.AccessDenied.AccessTokenPermissionDenied"}`
			}
		default:
			return nil, errors.New("unexpected provider request")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	worker, err := NewDingTalkDirectory(apps, dingtalk.New())
	if err != nil {
		t.Fatal(err)
	}
	worker.background = newDirectoryBudget(dingTalkPolicy)
	for _, step := range []struct {
		at                time.Time
		denied, confirmed bool
	}{
		{last.Add(-time.Hour), false, false},
		{last, false, false},
		{last.Add(time.Minute), true, false},
		{last.Add(time.Minute), false, true},
	} {
		denied = step.denied
		history = fmt.Sprintf(`{"records":[{"userId":"sample-1","leaveTime":%[1]q},{"userId":"sample-2","leaveTime":%[1]q}]}`, step.at.Format(time.RFC3339))
		var report SynchronizationReport
		err := worker.reconcileAll(ctx, func(r SynchronizationReport) {
			if r.Stage == "membership" {
				report = r
			}
		})
		confirmed := step.confirmed
		if denied && report.PermissionDenied != 2 || !denied && !confirmed && report.Unknown != 2 || report.Unavailable != 0 {
			t.Fatalf("unexpected recovery counts: %+v", report)
		}
		if confirmed && err != nil || !confirmed && !errors.Is(err, ErrSynchronizationIncomplete) {
			t.Fatalf("departure after confirmation=%v: %v", confirmed, err)
		}
		var matched int
		err = store.pool.QueryRow(ctx, `SELECT count(*) FROM member_auth_factor_bindings b
 JOIN members m ON m.id=b.member_id JOIN authentication_factors f ON f.id=b.authentication_factor_id
 WHERE b.provider_id=$1 AND m.external_departure=($2 AND f.subject='sample-1')
 AND b.employment_departed=($2 AND f.subject<>'sample-3')
 AND CASE WHEN f.subject='sample-3' THEN b.employment_confirmed_at>$3
 WHEN $2 THEN b.employment_confirmed_at IS NULL ELSE b.employment_confirmed_at=$3 END`, app.ProviderID, confirmed, last).Scan(&matched)
		if err != nil || matched != 3 {
			t.Fatalf("matching employment and access states=%d: %v", matched, err)
		}
	}
}
