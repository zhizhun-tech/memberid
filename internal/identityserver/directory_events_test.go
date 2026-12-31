package identityserver

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestDirectoryReceiverRouting(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	issuer := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, webhook := range []bool{false, true} {
		d := &identity.DingTalkDirectory{Webhook: webhook}
		server := httptest.NewTLSServer(directoryReceiver(issuer, d, &identity.FeishuApplications{Webhook: webhook}))
		defer server.Close()
		check := func(method, path string, want int) {
			t.Helper()
			req, err := http.NewRequest(method, server.URL+path, strings.NewReader("private-body"))
			if err != nil {
				t.Fatal(err)
			}
			r, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Body.Close()
			data, err := io.ReadAll(r.Body)
			if err != nil || r.StatusCode != want || len(data) > 0 {
				t.Fatal("callback routing", method, want, r.StatusCode, err)
			}
		}
		check("POST", "/auth/dingtalk/callback", 204)
		check("POST", "/account/dingtalk/callback", 204)
		check("POST", "/api/v1/organizations", 204)
		for _, kind := range []string{"dingtalk", "feishu"} {
			path := "/directory-events/" + kind + "/private-route?signature=private-signature"
			if webhook {
				check("GET", path, 405)
				check("POST", path, 400)
				check("POST", path+"%zz", 400)
			} else {
				check("POST", path, 204)
			}
		}
	}
	if strings.Contains(logs.String(), "private-") || !strings.Contains(logs.String(), "Directory callback failed") ||
		!strings.Contains(logs.String(), `"reason":"request"`) || !strings.Contains(logs.String(), `"reason":"route_or_event"`) {
		t.Fatal("callback diagnostic missing or contains sensitive data")
	}
}
