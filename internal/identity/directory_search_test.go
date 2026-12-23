package identity

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

type pageDirectory struct {
	DingTalkDirectoryProvider
	starts []int
	fail   bool
}

func (d *pageDirectory) SearchEmployees(_ context.Context, _, _, _, _ string, start int, visit func(int, dingtalk.DirectoryEmployee) bool) error {
	d.starts = append(d.starts, start)
	for i := start; i < 114; i++ {
		if d.fail && i == start+5 {
			return dingtalk.ErrRateLimited
		}
		name := "Example"
		if i < 4 {
			name = "Other"
		}
		if !visit(i, dingtalk.DirectoryEmployee{UserID: fmt.Sprint(i), Name: name}) {
			break
		}
	}
	return nil
}

func TestDingTalkVisibleOffsets(t *testing.T) {
	var pages dingTalkPages
	d := new(pageDirectory)
	search := func(key string, offset int) ([]dingtalk.DirectoryEmployee, int, error) {
		return pages.search(t.Context(), d, DingTalkCredentials{}, key, "Example", offset)
	}
	for offset := 0; offset <= 100; offset += 10 {
		items, next, err := search("one", offset)
		if err != nil || len(items) != 10 || items[0].UserID != fmt.Sprint(offset+4) || (next > 0) != (offset < 100) {
			t.Fatal(offset, items, next, err)
		}
		if offset > 0 && d.starts[len(d.starts)-1] != offset+4 {
			t.Fatal("repeated earlier details", d.starts)
		}
		if next > 0 {
			pages.remember("one", offset+10, next)
		}
	}
	items, _, err := search("other", 100)
	if err != nil || d.starts[len(d.starts)-1] != 0 || items[0].UserID != "104" {
		t.Fatal("different search reused a position", d.starts, err)
	}
	d.fail = true
	if items, next, err := search("one", 100); !errors.Is(err, dingtalk.ErrRateLimited) || items != nil || next != 0 {
		t.Fatal("partial page after detail failure", err)
	}
}

func TestDirectoryVisiblePagination(t *testing.T) {
	if !employeeMatch("00123", "user", "00123", "Alex") || !employeeMatch("小明", "user", "", "Alex", "王小明") || employeeMatch("123", "user", "00123", "Alex") || employeeMatch("", "user", "", "") {
		t.Fatal("unexpected match")
	}
	pages := [][]int{{-1, -2}, {1, 2, 3, 4, 5, 6, 7, 8, 9, -3}, {10, -4}, {-5, -6}}
	fetch := func(offset int) ([]int, bool, error) { n := offset / 10; return pages[n], n+1 < len(pages), nil }
	match := func(n int) bool { return n > 0 }
	first, more, err := matchingPage(t.Context(), 0, fetch, match)
	if len(first) != 10 || more || err != nil {
		t.Fatal(first, more, err)
	}
	pages = append(pages, []int{11, -7})
	_, more, err = matchingPage(t.Context(), 0, fetch, match)
	if !more || err != nil {
		t.Fatal(more, err)
	}
	last, more, err := matchingPage(t.Context(), 10, fetch, match)
	if !slices.Equal(last, []int{11}) || more || err != nil {
		t.Fatal(last, more, err)
	}
}
