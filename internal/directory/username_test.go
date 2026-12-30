package directory

import (
	"encoding/json"
	"testing"
)

func TestMappedEmailEvidence(t *testing.T) {
	for _, raw := range []string{`{}`, `{"email":null}`, `{"email":false}`, `{"email":"first","email":""}`, `{"email":""}`, `{"email":"value"}`} {
		fields := Fields{Source: "email", EmailSource: "email"}
		var reply struct {
			Email Field `json:"email"`
		}
		fields.Select(nil, &reply.Email, nil)
		if err := json.Unmarshal([]byte(raw), &reply); err != nil {
			t.Fatal(err)
		}
		switch raw {
		case `{"email":""}`:
			if fields.Email == nil || *fields.Email != "" {
				t.Fatal("explicit removal lost")
			}
		case `{"email":"value"}`:
			if fields.Email == nil || *fields.Email != "value" || fields.Value != "value" {
				t.Fatal("missing shared field")
			}
		default:
			if fields.Email != nil || fields.Value != "" {
				t.Fatal("ambiguous response treated as authoritative", raw)
			}
		}
	}
}
