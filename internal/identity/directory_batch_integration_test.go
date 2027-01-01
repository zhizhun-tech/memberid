//go:build integration

package identity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"

	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

type batchDingTalk struct {
	DingTalkAuthorizationChecker
	names map[string]string
}

func (b batchDingTalk) SearchEmployees(_ context.Context, _, _, _, _ string, n int, visit func(int, dingtalk.DirectoryEmployee) bool) error {
	for i := n; i < 50; i++ {
		id := fmt.Sprintf("employee%d", i)
		if !visit(i, dingtalk.DirectoryEmployee{UserID: id, UnionID: id, Name: "Alex"}) {
			break
		}
	}
	return nil
}
func (b batchDingTalk) VerifyMember(_ context.Context, _, _, _ string, subject dingtalk.Subject, field *directory.Fields) (dingtalk.Member, error) {
	id := subject.UnionID
	field.Value = b.names[id]
	return dingtalk.Member{UserID: id, UnionID: id, DisplayName: "Alex"}, nil
}

type batchFeishu struct {
	checkFeishuFunc
	names   map[string]string
	waiting string
}

func (b *batchFeishu) SearchEmployees(_ context.Context, _, _, _, token string) ([]feishu.Employee, string, error) {
	n := 0
	if token != "" {
		_, _ = fmt.Sscan(token, &n)
	}
	var items []feishu.Employee
	for i := n; i < n+10; i++ {
		items = append(items, feishu.Employee{OpenID: fmt.Sprintf("employee%d", i), Name: "Alex"})
	}
	next := ""
	if n < 40 {
		next = fmt.Sprint(n + 10)
	}
	return items, next, nil
}
func (b *batchFeishu) Employee(_ context.Context, _, _, id string, field *directory.Fields) (feishu.Employee, error) {
	field.Value = b.names[id]
	return feishu.Employee{OpenID: id, Name: "Alex", Waiting: b.waiting}, nil
}
func TestDirectoryBatch(t *testing.T) {
	for _, kind := range []string{"dingtalk", "feishu"} {
		for _, strict := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/strict-%t", kind, strict), func(t *testing.T) {
				f := newProvisioningFixture(t)
				s, ctx, actor, org, id := f.service, t.Context(), f.actor, f.app.OrganizationID, f.app.ProviderID
				names := map[string]string{}
				for i := range 50 {
					names[fmt.Sprintf("employee%d", i)] = fmt.Sprintf("job%03d", i)
				}
				names["employee0"], names["employee1"] = "Same", "same"
				fs := &batchFeishu{checkFeishuFunc: func(context.Context, string, string) error { return nil }, names: names}
				var err error
				key := make([]byte, 32)
				rand.Read(key)
				s.feishu, err = NewFeishuApplications(s.store, key, fs)
				if err != nil {
					t.Fatal(err)
				}
				rule := "jobNumber"
				enabled := true
				app, err := s.ConfigureProvider(ctx, actor, org, "feishu", "", ProviderInput{DisplayName: "Test", TenantID: "example", ClientID: "cli_example", ClientSecret: rand.Text(), Enabled: &enabled, UsernameSource: &rule, RejectMissingUsername: &strict})
				if err != nil {
					t.Fatal(err)
				}
				search := s.SearchDingTalkEmployees
				if kind == "feishu" {
					search = s.SearchFeishuEmployees
					id = app.ID
				} else {
					s.dingTalk.checker = batchDingTalk{f.provider.DingTalkAuthorizationChecker, names}
					if _, err = s.store.pool.Exec(ctx, "UPDATE dingtalk_applications SET username_source='jobNumber',reject_missing_username=$1 WHERE provider_id=$2", strict, id); err != nil {
						t.Fatal(err)
					}
				}
				b, err := s.batchSource(ctx, actor, org, kind, id)
				if err != nil {
					t.Fatal(err)
				}
				var selections, tokens []string
				evidence := func(sel string) string {
					t.Helper()
					v, err := s.DirectoryBatchEvidence(ctx, actor, org, kind, id, sel)
					if err != nil {
						t.Fatal(err)
					}
					return v
				}
				for start := 0; ; {
					page, err := search(ctx, actor, org, id, "Alex", start)
					if err != nil {
						t.Fatal(err)
					}
					for _, item := range page.Items {
						var pick directorySelection
						if err := b.open("", item.Selection, &pick); err != nil {
							t.Fatal(err)
						}
						pick.Expires = time.Now().Add(-time.Minute)
						expired := b.seal("", pick)
						selections = append(selections, expired)
						tokens = append(tokens, evidence(expired))
					}
					if page.NextOffset == nil {
						break
					}
					start = *page.NextOffset
				}
				if len(tokens) != 50 {
					t.Fatal("paging", len(tokens))
				}
				raw, _ := json.Marshal(tokens)
				if len(raw)+128 > 32<<10 {
					t.Fatal("preview exceeds body limit")
				}
				preview := func(entries []string) []BatchPreviewRow {
					t.Helper()
					rows, err := s.DirectoryBatchPreview(ctx, actor, org, kind, id, entries)
					if err != nil {
						t.Fatal(err)
					}
					return rows
				}
				if _, err = s.DirectoryBatchPreview(ctx, actor, org, kind, id, append(tokens, tokens[0])); !errors.Is(err, ErrInvalid) {
					t.Fatal("limit", err)
				}
				if len(preview([]string{tokens[0], evidence(selections[0])})) != 1 {
					t.Fatal("duplicate employee")
				}
				if kind == "dingtalk" {
					if _, err := s.DirectoryBatchPreview(ctx, actor, org, "feishu", app.ID, tokens); !errors.Is(err, ErrConflict) {
						t.Fatal("mixed sources", err)
					}
				}
				for _, row := range preview([]string{tokens[1], tokens[0]}) {
					if row.Reason != "batchConflict" || row.Reject != strict || row.Username != "" {
						t.Fatal("collision", row.Reason)
					}
				}
				if row := preview(tokens[1:2])[0]; row.Username != "same" || row.Reject {
					t.Fatal("removal", row.Username)
				}
				rows := preview(tokens)
				for _, row := range rows[:2] {
					if row.Reason != "batchConflict" || row.Reject != strict {
						t.Fatal("asymmetry")
					}
				}
				confirm := func(i int, v BatchPreviewRow) (DirectoryProvisioningResult, error) {
					return s.ConfirmDirectoryRow(ctx, actor, org, kind, id, selections[i], v.Confirmation)
				}
				if _, err = confirm(3, rows[2]); !errors.Is(err, ErrConflict) {
					t.Fatal("selection substitution", err)
				}
				names["employee3"] = "changed"
				if _, err = confirm(3, rows[3]); !errors.Is(err, ErrReviewChanged) {
					t.Fatal("username changed", err)
				}
				names["employee3"] = "job003"
				if kind == "feishu" {
					fs.waiting = "activation"
					if _, err = confirm(4, rows[4]); !errors.Is(err, ErrReviewChanged) {
						t.Fatal("status changed", err)
					}
					fs.waiting = ""
				}
				// Simulate an independent username claim between review and confirmation.
				names["employee49"] = names["employee5"]
				claimed := preview([]string{evidence(selections[49])})[0]
				if _, err = confirm(49, claimed); err != nil {
					t.Fatal(err)
				}
				if _, err = confirm(5, rows[5]); !errors.Is(err, ErrReviewChanged) {
					t.Fatal("concurrent claim", err)
				}
				rows[5] = preview([]string{evidence(selections[5])})[0]
				if rows[5].Reason != "taken" || rows[5].Reject != strict {
					t.Fatal("taken", rows[5])
				}
				for i, row := range rows[:49] {
					if row.Reject {
						if row.Confirmation != "" {
							t.Fatal("skip can commit")
						}
						continue
					}
					result, err := confirm(i, row)
					if err != nil || !result.Created || result.UsernameIssue != row.Reason {
						t.Fatal(i, result, err)
					}
					if i == 2 {
						if _, err := confirm(i, row); !errors.Is(err, ErrReviewChanged) {
							t.Fatal("new binding not reviewed", err)
						}
						retry := preview([]string{evidence(selections[i])})[0]
						same, err := confirm(i, retry)
						if err != nil || !retry.Reuse || same.Created || same.MemberID != result.MemberID {
							t.Fatal("lost response", err)
						}
					}
				}
				want := 50
				if strict {
					want = 47
				}
				var count int
				if err := s.store.pool.QueryRow(ctx, `SELECT count(*) FROM management_events WHERE action='member.directoryProvision' AND organization_uuid=$1`, org).Scan(&count); err != nil || count != want {
					t.Fatal(count, err)
				}
			})
		}
	}
}

func TestDirectoryBatchAuthorityRevocation(t *testing.T) {
	f := newProvisioningFixture(t)
	s, ctx, org, id := f.service, t.Context(), f.app.OrganizationID, f.app.ProviderID
	administratorMember(t, s.store, org, 2)
	sel := f.pick(t)
	token, err := s.DirectoryBatchEvidence(ctx, f.actor, org, "dingtalk", id, sel)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.DirectoryBatchPreview(ctx, f.actor, org, "dingtalk", id, []string{token})
	if err != nil || len(rows) != 1 {
		t.Fatal(err)
	}
	other, _ := organizationAndMember(t, s.store)
	if _, err = s.DirectoryBatchPreview(ctx, f.actor, other.ID, "dingtalk", id, []string{token}); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	f.provider.verify = func() error {
		if err := s.store.SetAdministrator(ctx, OperatorPrincipal(), org, f.actor.memberID.String(), false); err != nil {
			t.Fatal(err)
		}
		return nil
	}
	if _, err = s.ConfirmDirectoryRow(ctx, f.actor, org, "dingtalk", id, sel, rows[0].Confirmation); !errors.Is(err, ErrManagementSession) {
		t.Fatal("revoked actor", err)
	}
	var wrote bool
	if err := s.store.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM dingtalk_identities WHERE provider_id=$1) OR EXISTS(SELECT FROM management_events WHERE action='member.directoryProvision')`, id).Scan(&wrote); err != nil || wrote {
		t.Fatal("unauthorized writes", err)
	}
}
