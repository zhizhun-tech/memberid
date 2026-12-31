package identityserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Route only event requests here. Leave the issuer's own path handling intact.
func directoryReceiver(issuer http.Handler, d *identity.DingTalkDirectory, f *identity.FeishuApplications) http.Handler {
	if !d.Webhook {
		return issuer
	}
	prefix := identity.DirectoryCallbackPath("dingtalk", "")
	feishuPrefix := identity.DirectoryCallbackPath("feishu", "")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind, timeout := "dingtalk", 1200*time.Millisecond
		id, match := strings.CutPrefix(r.URL.Path, prefix)
		if !match && f != nil && f.Webhook {
			id, match = strings.CutPrefix(r.URL.Path, feishuPrefix)
			kind, timeout = "feishu", 2500*time.Millisecond
		}
		if !match {
			issuer.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		// Leave room for encoding and the return trip inside each provider's window.
		start := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		deadline, _ := ctx.Deadline()
		controller := http.NewResponseController(w)
		if controller.SetReadDeadline(deadline) == nil {
			defer controller.SetReadDeadline(time.Time{})
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		query, qerr := url.ParseQuery(r.URL.RawQuery)
		var reply []byte
		reason := "processing"
		if err != nil || qerr != nil {
			err = identity.ErrInvalid
			reason = "request"
		} else if kind == "feishu" {
			reply, err = f.ReceiveCallback(ctx, id, r.Header, body)
		} else {
			reply, err = d.ReceiveCallback(ctx, id, query, body)
			if err != nil {
				if category := dingtalk.CallbackFailureReason(err); category != "" {
					reason = category
				} else if errors.Is(err, identity.ErrNotFound) {
					reason = "not_found"
				} else if errors.Is(err, identity.ErrInvalid) {
					reason = "route_or_event"
				}
			}
		}
		if err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, identity.ErrInvalid) || errors.Is(err, identity.ErrNotFound) {
				status = http.StatusBadRequest
			}
			slog.Warn("Directory callback failed", "provider", kind, "reason", reason, "status", status, "timeout", errors.Is(ctx.Err(), context.DeadlineExceeded), "elapsedMs", time.Since(start).Milliseconds())
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write(reply); err != nil {
			slog.Warn("Directory callback acknowledgement failed", "provider", kind)
		}
	})
}
