package managementserver

import (
	"bytes"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/contracts"
)

func TestManagementDocumentation(t *testing.T) {
	const docs = "docs.example.test"
	const alternate = "api.example.test"
	const root = "/api/v1/docs/"
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	request := func(h http.Handler, host, path string, status int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "https://"+host+path, nil)
		r.Header.Set("X-Forwarded-Host", docs)
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s%s returned %d, want %d", host, path, w.Code, status)
		}
		return w.Body.Bytes()
	}
	disabled, err := withDocumentation(api, "")
	if err != nil {
		t.Fatal(err)
	}
	request(disabled, docs, root, 401)
	h, err := withDocumentation(api, docs)
	if errors.Is(err, fs.ErrNotExist) && h == nil {
		t.Log("unbundled builds refuse to enable documentation")
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	request(h, docs, "/api/v1/me", 401)
	request(h, alternate, "/api/v1/me", 401)
	for _, file := range []string{"", "openapi.json", "init.js", "swagger-ui.css", "swagger-ui-bundle.js", "NOTICES.txt"} {
		request(h, alternate, root+file, 421)
		data := request(h, docs, root+file, 200)
		if file == "openapi.json" {
			want, err := contracts.Management.Document()
			if err != nil || !bytes.Equal(data, want) {
				t.Fatal("management documentation and contract diverged", err)
			}
		}
	}
}
