package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

func TestSynchronizationWarnings(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&out, nil))
	warn := func(r SynchronizationReport) { r.Warn(logger) }
	report := SynchronizationReport{Provider: "dingtalk", Stage: "membership"}
	report.send(t.Context(), warn)
	for _, err := range []error{
		unavailableProvider(fmt.Errorf("private provider response: %w", dingtalk.ErrRateLimited)),
		unavailableProvider(dingtalk.ErrDirectoryPermission), ErrConflict, ErrProviderConfiguration,
		unavailableProvider(errors.New("private upstream body")),
		fmt.Errorf("private request: %w", dingtalk.ErrTransport),
		errors.New("private database address"),
	} {
		report.record(err, "database")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	report.send(canceled, warn)
	if out.Len() != 0 {
		t.Fatal("warning on success or shutdown")
	}
	report.send(t.Context(), warn)
	var got struct {
		Provider, Stage string
		Failures        map[string]int
	}
	expected := map[string]int{"rate_limited": 1, "permission_denied": 1, "stale_state": 1, "local_credentials": 1, "upstream_unavailable": 1, "database": 1, "transport": 1}
	if json.Unmarshal(out.Bytes(), &got) != nil || got.Provider != "dingtalk" || got.Stage != "membership" || !maps.Equal(got.Failures, expected) || bytes.Contains(out.Bytes(), []byte("private")) {
		t.Fatal("missing or unsafe diagnostics", out.String())
	}
	out.Reset()
	reportDingTalkFailure(t.Context(), warn, "stream_open", fmt.Errorf("private ticket: %w", dingtalk.ErrClientRejected), "upstream_unavailable")
	if !bytes.Contains(out.Bytes(), []byte("client_rejected")) || bytes.Contains(out.Bytes(), []byte("private")) || bytes.Contains(out.Bytes(), []byte("authorization_denied")) {
		t.Fatal("stream rejection confused with revocation", out.String())
	}
	if synchronizationReason(unavailableProvider(feishu.ErrAuthorizationDenied), "database") != "authorization_denied" {
		t.Fatal("lost explicit denial")
	}
}
