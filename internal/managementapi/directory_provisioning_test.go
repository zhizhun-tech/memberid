package managementapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

func TestDirectoryFailureCorrelation(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	var last string
	for range 2 {
		output.Reset()
		response := httptest.NewRecorder()
		respondDirectory(response, nil, &dingtalk.DirectoryError{Operation: dingtalk.MembershipLookup, Cause: errors.New("private diagnostic")})
		var problem map[string]string
		var event map[string]any
		if response.Code != 503 || json.Unmarshal(response.Body.Bytes(), &problem) != nil || json.Unmarshal(output.Bytes(), &event) != nil {
			t.Fatal("expected a public error and one diagnostic")
		}
		ref := problem["requestReference"]
		if ref == "" || ref == last || event["requestReference"] != ref || event["operation"] != "membershipLookup" || event["reason"] != "unavailable" {
			t.Fatal("expected a fresh reference matching the operator event")
		}
		if len(problem) != 3 || problem["operation"] != "membershipLookup" || problem["error"] != "provider_unavailable" || bytes.Contains(output.Bytes(), []byte("private")) {
			t.Fatal("unexpected exposure of diagnostic information")
		}
		last = ref
	}
}
