package directory

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type budgetKey struct{}

// RequestBudget belongs to one source. The worker serializes its use across
// checks, including every HTTP request in a multi-step directory lookup.
type RequestBudget struct {
	Spacing    time.Duration
	next       time.Time
	RetryUntil time.Time
}

func WithRequestBudget(ctx context.Context, budget *RequestBudget) context.Context {
	return context.WithValue(ctx, budgetKey{}, budget)
}

// WaitRequest leaves interactive requests outside the background budget.
func WaitRequest(ctx context.Context) error {
	b, ok := ctx.Value(budgetKey{}).(*RequestBudget)
	if !ok {
		return ctx.Err()
	}
	if delay := time.Until(b.next); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b.next = time.Now().Add(b.Spacing)
	return nil
}

func ObserveRetry(ctx context.Context, response *http.Response) {
	if response.StatusCode == http.StatusTooManyRequests || response.StatusCode == http.StatusServiceUnavailable {
		ObserveRetryAfter(ctx, response.Header.Get("Retry-After"))
	}
}

func ObserveRetryAfter(ctx context.Context, value string) {
	b, ok := ctx.Value(budgetKey{}).(*RequestBudget)
	if !ok {
		return
	}
	value = strings.TrimSpace(value)
	var retry time.Time
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		retry = time.Now().Add(time.Duration(seconds) * time.Second)
	} else if date, err := http.ParseTime(value); err == nil {
		retry = date
	}
	if b.RetryUntil.Before(retry) {
		b.RetryUntil = retry
	}
}
