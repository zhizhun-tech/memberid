package directory

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type retryKey struct{}

// TrackRetry records the provider's lower bound for the next background
// check without exposing response headers or changing interactive errors.
func TrackRetry(ctx context.Context, until *time.Time) context.Context {
	return context.WithValue(ctx, retryKey{}, until)
}

func ObserveRetry(ctx context.Context, response *http.Response) {
	until, ok := ctx.Value(retryKey{}).(*time.Time)
	if !ok || (response.StatusCode != http.StatusTooManyRequests && response.StatusCode != http.StatusServiceUnavailable) {
		return
	}
	value := strings.TrimSpace(response.Header.Get("Retry-After"))
	var retry time.Time
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		retry = time.Now().Add(time.Duration(seconds) * time.Second)
	} else if date, err := http.ParseTime(value); err == nil {
		retry = date
	}
	if until.Before(retry) {
		*until = retry
	}
}
