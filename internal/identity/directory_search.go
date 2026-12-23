package identity

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

// Each hint maps the next visible offset to a verified upstream position.
// On eviction, a different replica or a direct jump, count matches from zero.
type dingTalkPages struct {
	mu    sync.Mutex
	hints map[string]dingTalkPosition
}

type dingTalkPosition struct {
	offset, start int
	expires       time.Time
}

func (pages *dingTalkPages) remember(key string, offset, start int) {
	pages.mu.Lock()
	defer pages.mu.Unlock()
	if pages.hints == nil || len(pages.hints) >= 256 {
		pages.hints = make(map[string]dingTalkPosition)
	}
	pages.hints[key] = dingTalkPosition{offset, start, time.Now().Add(time.Minute)}
}

func (pages *dingTalkPages) search(ctx context.Context, provider directoryProvider, app DingTalkCredentials, key, query string, offset int) ([]dingtalk.DirectoryEmployee, int, error) {
	pages.mu.Lock()
	hint := pages.hints[key]
	pages.mu.Unlock()
	start := 0
	if hint.offset == offset && time.Now().Before(hint.expires) {
		start, offset = hint.start, 0
	}
	var resume int
	items := make([]dingtalk.DirectoryEmployee, 0, dingtalk.DirectoryPageSize)
	err := provider.SearchEmployees(ctx, app.CorpID, app.ClientID, app.Secret, query, start, func(pos int, e dingtalk.DirectoryEmployee) bool {
		if !employeeMatch(query, e.UserID, e.JobNumber, e.Name) {
			return true
		}
		if offset > 0 {
			offset--
			return true
		}
		if len(items) == cap(items) {
			resume = pos
			return false
		}
		items = append(items, e)
		return true
	})
	if err != nil {
		return nil, 0, err
	}
	return items, resume, nil
}

func employeeMatch(q, id, job string, names ...string) bool {
	if q == "" {
		return false
	}
	if q == job || q == id {
		return true
	}
	for _, name := range names {
		if strings.Contains(strings.ToLower(name), strings.ToLower(q)) {
			return true
		}
	}
	return false
}

// Offset counts visible employees only. Look ahead to a verified match before
// advertising a next page, even when the upstream API also matches contacts.
func matchingPage[T any](ctx context.Context, offset int, fetch func(int) ([]T, bool, error), match func(T) bool) ([]T, bool, error) {
	items := make([]T, 0, dingtalk.DirectoryPageSize)
	for pos := 0; pos <= 10000; pos += dingtalk.DirectoryPageSize {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		page, more, err := fetch(pos)
		if err != nil {
			return nil, false, err
		}
		for _, e := range page {
			if !match(e) {
				continue
			}
			if offset > 0 {
				offset--
				continue
			}
			if len(items) == cap(items) {
				return items, true, nil
			}
			items = append(items, e)
		}
		if !more {
			break
		}
	}
	return items, false, nil
}
