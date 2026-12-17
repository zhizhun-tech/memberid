package identity

import (
	"strings"
	"testing"
)

func TestInitialUsername(t *testing.T) {
	for _, tc := range []struct{ source, value, name, issue string }{
		{"none", "A", "", ""},
		{"jobNumber", "A-045", "a-045", ""},
		{"jobNumber", "K", "", "invalid"},
		{"jobNumber", strings.Repeat("a", 65), "", "invalid"},
		{"email", "Taylor.Wu@example.com", "taylor.wu", ""},
		{"email", "taylor+ops@example.com", "", "invalid"},
		{"email", "valid@-invalid.example", "", "invalid"},
		{"enterpriseEmail", "A@example.invalid", "a", ""},
		{"enterpriseEmail", "", "", "missing"},
	} {
		for _, reject := range []bool{false, true} {
			got := (Provider{UsernameSource: tc.source, RejectMissingUsername: reject}).proposedUsername(tc.value)
			if got.Username != tc.name || got.Reason != tc.issue || got.Reject != (reject && tc.issue != "") {
				t.Errorf("%s: %+v", tc.source, got)
			}
		}
	}
}
