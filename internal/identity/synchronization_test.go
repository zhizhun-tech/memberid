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
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

func TestStreamReconnectDelay(t *testing.T) {
	var delay time.Duration
	for _, seconds := range []int{3, 6, 12, 24, 48, 60, 60} {
		delay = streamBackoff(delay, time.Second)
		if delay != time.Duration(seconds)*time.Second {
			t.Fatal("unstable session reset retry delay", delay)
		}
		if wait := streamJitter(delay); wait < delay*4/5 || wait > delay {
			t.Fatal("out-of-bounds reconnect delay", wait)
		}
	}
	if streamBackoff(delay, 2*time.Minute) != 3*time.Second {
		t.Fatal("stable session retained stale backoff")
	}
}

func TestStreamDiagnostics(t *testing.T) {
	for cause, category := range map[error]string{
		dingtalk.ErrHeartbeatTimeout: "heartbeat_timeout",
		dingtalk.ErrStreamClosed:     "peer_closed",
		dingtalk.ErrStreamProtocol:   "stream_protocol",
		dingtalk.ErrTransport:        "transport",
	} {
		report := SynchronizationReport{Provider: "dingtalk", Stage: "stream_session"}
		report.record(fmt.Errorf("private response: %w", cause), "upstream_unavailable")
		if !maps.Equal(report.Failures, map[string]int{category: 1}) {
			t.Fatal("incorrect stream failure", report.Failures)
		}
	}
}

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
