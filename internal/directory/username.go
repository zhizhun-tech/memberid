// Package directory contains shared DingTalk and Feishu transport and field handling.
package directory

import (
	"encoding/json"
	"time"
)

// Field distinguishes an explicit empty string from absent, null, malformed
// or repeated properties. Optional data must not break a membership check.
type Field struct {
	username *string
	profile  **string
	seen     bool
}

func (f *Field) UnmarshalJSON(raw []byte) error {
	if f.username == nil && f.profile == nil {
		return nil
	}
	var value *string
	if f.seen || json.Unmarshal(raw, &value) != nil {
		value = nil
	}
	f.seen = true
	if f.profile != nil {
		*f.profile = value
	}
	if f.username != nil {
		*f.username = ""
		if value != nil {
			*f.username = *value
		}
	}
	return nil
}

// Fields selects independent values from the same directory response.
// Source and Value belong to the initial username rule.
type Fields struct {
	Source, Value string
	Revision      int64
	Started       time.Time
	EmailSource   string
	Email         *string
}

func (u *Fields) Select(job, email, enterprise *Field) {
	if u == nil {
		return
	}
	switch u.Source {
	case "jobNumber":
		job.username = &u.Value
	case "email":
		email.username = &u.Value
	case "enterpriseEmail":
		enterprise.username = &u.Value
	}
	switch u.EmailSource {
	case "email":
		email.profile = &u.Email
	case "enterpriseEmail":
		enterprise.profile = &u.Email
	}
}
