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

// Exercise the real provider client and both scans, with only HTTP stubbed.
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
	mappingStatus := http.StatusOK
	var sample2Details string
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
			if req.Union == "sample-3" || req.Union == "sample-2" && sample2Details != "" {
				body = fmt.Sprintf(`{"errcode":0,"result":{"userid":%q,"contact_type":0}}`, req.Union)
			} else {
				status = mappingStatus
			}
		case "/topapi/v2/user/get":
			var req struct {
				UserID string `json:"userid"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				return nil, err
			}
			body = `{"errcode":0,"result":{"userid":"sample-3","unionid":"sample-3"}}`
			if req.UserID == "sample-2" {
				body = sample2Details
			}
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

	// The operator has its own directory, independent of the worker's backoff.
	operator, err := NewDingTalkDirectory(apps, dingtalk.New())
	if err != nil {
		t.Fatal(err)
	}
	reconcile := func(present, departed, unavailable int, want error) {
		t.Helper()
		got, err := operator.ReconcileSource(ctx, app.OrganizationID, app.ProviderID)
		if !errors.Is(err, want) || got.Checked != 3 || got.Present != present || got.Departed != departed || got.Unavailable != unavailable || got.Conflicts != 0 {
			t.Fatalf("reconcile: checked=%d present=%d departed=%d unavailable=%d conflicts=%d err=%v",
				got.Checked, got.Present, got.Departed, got.Unavailable, got.Conflicts, err)
		}
	}
	reconcile(1, 2, 0, nil)
	mappingStatus = http.StatusServiceUnavailable
	reconcile(1, 0, 2, ErrSynchronizationIncomplete)
	mappingStatus = http.StatusOK
	// The same code from employee details cannot settle the check.
	sample2Details = `{"errcode":60121}`
	reconcile(1, 1, 1, ErrSynchronizationIncomplete)
	sample2Details = ""
	if _, err := store.pool.Exec(ctx, "UPDATE dingtalk_identities SET pending_directory_check=true WHERE provider_id=$1 AND union_id='sample-2'", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	reconcile(1, 1, 1, ErrSynchronizationIncomplete)
	var unchanged int
	err = store.pool.QueryRow(ctx, `SELECT count(*) FROM member_auth_factor_bindings b
 JOIN dingtalk_identities i ON i.provider_id=b.provider_id AND i.member_id=b.member_id
 JOIN members m ON m.id=b.member_id
 WHERE b.provider_id=$1 AND b.employment_departed AND b.employment_confirmed_at IS NULL
 AND b.employment_revision=2 AND m.external_departure=(i.union_id='sample-1')
 AND i.pending_directory_check=(i.union_id='sample-2')`, app.ProviderID).Scan(&unchanged)
	if err != nil || unchanged != 2 {
		t.Fatalf("unchanged departures=%d: %v", unchanged, err)
	}
	sample2Details = `{"errcode":0,"result":{"userid":"sample-2","unionid":"sample-2"}}`
	reconcile(2, 1, 0, nil)
	var confirmed bool
	err = store.pool.QueryRow(ctx, `SELECT NOT i.pending_directory_check AND NOT b.employment_departed AND b.employment_confirmed_at>$2
 FROM dingtalk_identities i JOIN member_auth_factor_bindings b ON b.provider_id=i.provider_id AND b.member_id=i.member_id
 WHERE i.provider_id=$1 AND i.union_id='sample-2'`, app.ProviderID, last).Scan(&confirmed)
	if err != nil || !confirmed {
		t.Fatalf("verified return recorded=%v: %v", confirmed, err)
	}
}
