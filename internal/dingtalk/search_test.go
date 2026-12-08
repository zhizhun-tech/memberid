package dingtalk

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSearchEmployeesUsesScopedDetailsAndKeepsNamesDistinct(t *testing.T) {
	for _, denied := range []bool{false, true} {
		c := New()
		details := 0
		c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var response string
			switch r.URL.Path {
			case "/v1.0/oauth2/demo/token":
				response = `{"access_token":"synthetic","expires_in":3600}`
			case "/v1.0/contact/users/search":
				var body struct {
					Query        string `json:"queryWord"`
					Offset, Size int
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.Query != "Example" || body.Offset != 10 || body.Size != 10 || r.Header.Get("x-acs-dingtalk-access-token") != "synthetic" {
					t.Fatal("incorrect search request")
				}
				response = `{"list":["one","two"],"hasMore":false}`
			case "/topapi/v2/user/get":
				var body map[string]string
				if json.NewDecoder(r.Body).Decode(&body) != nil || r.URL.Query().Get("access_token") != "synthetic" {
					t.Fatal("incorrect detail request")
				}
				id := body["userid"]
				details++
				response = fmt.Sprintf(`{"errcode":0,"result":{"userid":%q,"unionid":%q,"name":"Example","job_number":%q,"title":"Engineer","mobile":"not exposed"}}`, id, "union-"+id, id)
				if denied && details == 2 {
					response = `{"errcode":50004}`
				}
			default:
				t.Fatalf("unexpected provider path %s", r.URL.Path)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response)), Header: make(http.Header)}, nil
		})
		items, more, err := c.SearchEmployees(t.Context(), "demo", "app", "synthetic-secret", "Example", 10)
		if denied {
			if err == nil || len(items) != 0 {
				t.Fatal("inaccessible detail returned partial directory")
			}
			continue
		}
		if err != nil || more || len(items) != 2 || items[0].Name != items[1].Name || items[0].UnionID == items[1].UnionID || items[1].JobNumber != "two" {
			t.Fatalf("incorrect candidates: %v %v", items, err)
		}
	}
}
