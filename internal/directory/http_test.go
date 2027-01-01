package directory_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

type countingTransport int

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	*c++
	return nil, errors.New("synthetic transport failure")
}

func TestLocalDirectoryIsolation(t *testing.T) {
	// Even a broken implementation must not send a test credential upstream.
	var requests countingTransport
	original := http.DefaultTransport
	http.DefaultTransport = &requests
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, mode := range []string{"true", "", "true"} {
		t.Setenv("MEMBERID_LOCAL_DIRECTORY_OFFLINE", mode)
		ctx := t.Context()
		d, f := dingtalk.New(), feishu.New()
		requests = 0
		check := func(err, want error) {
			t.Helper()
			if !errors.Is(err, want) {
				t.Fatalf("expected unavailable result, got %v", err)
			}
		}
		check(d.CheckAuthorization(ctx, "corp", "app", "synthetic"), dingtalk.ErrUnavailable)
		_, err := d.VerifyMember(ctx, "corp", "app", "synthetic", dingtalk.Subject{UnionID: "person"}, nil)
		check(err, dingtalk.ErrUnavailable)
		check(d.Stream(ctx, "app", "synthetic", nil, func(context.Context, dingtalk.DirectoryEvent) error {
			t.Fatal("unexpected event")
			return nil
		}), dingtalk.ErrUnavailable)
		_, err = d.CheckDirectory(ctx, "corp", "app", "synthetic", "person")
		check(err, dingtalk.ErrUnavailable)
		check(f.CheckAuthorization(ctx, "cli_app", "synthetic"), feishu.ErrUnavailable)
		_, err = f.Membership(ctx, "cli_app", "synthetic", "person", nil)
		check(err, feishu.ErrUnavailable)
		_, _, err = f.SearchEmployees(ctx, "cli_app", "synthetic", "person", "")
		check(err, feishu.ErrUnavailable)
		want := countingTransport(7)
		if mode == "true" {
			want = 0
		}
		if requests != want {
			t.Errorf("offline=%q, got %d outbound requests, want %d", mode, requests, want)
		}
	}
}
