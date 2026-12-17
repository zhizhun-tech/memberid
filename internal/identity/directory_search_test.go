package identity

import (
	"slices"
	"testing"
)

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
