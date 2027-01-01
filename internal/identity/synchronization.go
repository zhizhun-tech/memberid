package identity

import (
	"context"
	"errors"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

type MembershipCounts struct {
	Checked          int `json:"checked"`
	Pending          int `json:"pending"`
	Present          int `json:"present"`
	Departed         int `json:"departed"`
	Unavailable      int `json:"unavailable"`
	PermissionDenied int `json:"permissionDenied"`
	Unknown          int `json:"unknown"`
	Conflicts        int `json:"conflicts"`
}

// SynchronizationReport contains only fixed categories and aggregate counts.
// Never include provider objects, credentials, events or underlying errors.
type SynchronizationReport struct {
	Provider, Stage string
	Failures        map[string]int
	MembershipCounts
}

func (r SynchronizationReport) Warn(logger *slog.Logger) {
	if len(r.Failures) == 0 {
		return
	}
	const message = "Directory synchronization incomplete"
	logger = logger.With("provider", r.Provider, "stage", r.Stage, "failures", r.Failures)
	switch r.Stage {
	case "membership", "stream_membership":
		logger.Warn(message, slog.Group("membership",
			"checked", r.Checked, "present", r.Present, "pending", r.Pending, "departed", r.Departed,
			"unavailable", r.Unavailable, "permissionDenied", r.PermissionDenied, "unknown", r.Unknown, "conflicts", r.Conflicts))
	case "application", "stream_application":
		logger.Warn(message, "checked", r.Checked)
	default:
		logger.Warn(message)
	}
}

func (r *SynchronizationReport) record(err error, fallback string) {
	if r == nil || err == nil {
		return
	}
	if r.Failures == nil {
		r.Failures = make(map[string]int)
	}
	r.Failures[synchronizationReason(err, fallback)]++
}

func (r SynchronizationReport) send(ctx context.Context, report func(SynchronizationReport)) {
	if ctx.Err() == nil && report != nil {
		report(r)
	}
}

// Keep the original domain error for callers. Carry only the bounded category
// across boundaries that intentionally discard the provider error.
type providerFailure struct{ reason string }

func (e providerFailure) Error() string { return ErrProviderUnavailable.Error() }
func (e providerFailure) Unwrap() error { return ErrProviderUnavailable }
func unavailableProvider(err error) error {
	return providerFailure{synchronizationReason(err, "upstream_unavailable")}
}

func synchronizationReason(err error, fallback string) string {
	var failure providerFailure
	switch {
	case errors.Is(err, errSourceDeferred):
		return "backoff"
	case errors.As(err, &failure):
		return failure.reason
	case errors.Is(err, ErrProviderConfiguration):
		return "local_credentials"
	case errors.Is(err, ErrConflict), errors.Is(err, ErrIneligible), errors.Is(err, ErrNotFound), errors.Is(err, pgx.ErrNoRows):
		return "stale_state"
	case errors.Is(err, ErrInvalid):
		return "invalid_input"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, dingtalk.ErrHeartbeatTimeout):
		return "heartbeat_timeout"
	case errors.Is(err, dingtalk.ErrStreamClosed):
		return "peer_closed"
	case errors.Is(err, dingtalk.ErrStreamProtocol):
		return "stream_protocol"
	case errors.Is(err, dingtalk.ErrTransport), errors.Is(err, feishu.ErrTransport):
		return "transport"
	case errors.Is(err, dingtalk.ErrClientRejected):
		return "client_rejected"
	case errors.Is(err, dingtalk.ErrAuthorizationDenied), errors.Is(err, feishu.ErrAuthorizationDenied):
		return "authorization_denied"
	case errors.Is(err, dingtalk.ErrRateLimited), errors.Is(err, feishu.ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, dingtalk.ErrDirectoryPermission), errors.Is(err, feishu.ErrPermissionDenied):
		return "permission_denied"
	case errors.Is(err, dingtalk.ErrMembershipUnknown), errors.Is(err, feishu.ErrMembershipUnknown):
		return "membership_unknown"
	case errors.Is(err, ErrProviderUnavailable), errors.Is(err, dingtalk.ErrUnavailable), errors.Is(err, feishu.ErrUnavailable):
		return "upstream_unavailable"
	default:
		return fallback
	}
}
