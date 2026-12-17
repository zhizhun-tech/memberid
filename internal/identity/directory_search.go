package identity

import (
	"context"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"strings"
)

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
