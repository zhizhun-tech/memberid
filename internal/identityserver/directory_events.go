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

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Route only event requests here. Leave the issuer's own path handling intact.
func directoryReceiver(issuer http.Handler, d *identity.DingTalkDirectory) http.Handler {
	if !d.Webhook {
		return issuer
	}
	prefix := identity.DirectoryCallbackPath("dingtalk", "")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, match := strings.CutPrefix(r.URL.Path, prefix)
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
		// Leave room for encoding and the return trip inside the provider's 1.5 s window.
		start := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), 1200*time.Millisecond)
		defer cancel()
		deadline, _ := ctx.Deadline()
		controller := http.NewResponseController(w)
		if controller.SetReadDeadline(deadline) == nil {
			defer controller.SetReadDeadline(time.Time{})
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		query, qerr := url.ParseQuery(r.URL.RawQuery)
		var reply []byte
		if err != nil || qerr != nil {
			err = identity.ErrInvalid
		} else {
			reply, err = d.ReceiveCallback(ctx, id, query, body)
		}
		if err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, identity.ErrInvalid) || errors.Is(err, identity.ErrNotFound) {
				status = http.StatusBadRequest
			}
			slog.Warn("Directory callback failed", "provider", "dingtalk", "status", status, "timeout", errors.Is(ctx.Err(), context.DeadlineExceeded), "elapsedMs", time.Since(start).Milliseconds())
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write(reply); err != nil {
			slog.Warn("Directory callback acknowledgement failed", "provider", "dingtalk")
		}
	})
}
