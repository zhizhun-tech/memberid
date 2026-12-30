// Package directory contains shared DingTalk and Feishu transport and field handling.
package directory

import (
	"encoding/json"
	"strings"
	"time"
)

// Field distinguishes an explicit empty string from absent, null, malformed
// or repeated properties. Optional data must not break a membership check.
type Field struct {
	text    *string
	profile **string
	seen    bool
}

func Text(value *string) Field { return Field{text: value} }

func (f *Field) UnmarshalJSON(raw []byte) error {
	if f.text == nil && f.profile == nil {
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
	if f.text != nil {
		*f.text = ""
		if value != nil {
			*f.text = *value
		}
	}
	return nil
}

// Fields selects independent values from the same directory response.
// Source and Value belong to the initial username rule.
type Fields struct {
	Source, Value           string
	Revision                int64
	Started                 time.Time
	NameSource, DisplayName string
	EmailSource             string
	Email                   *string
}

func (u *Fields) SelectName(name, english string) {
	if u == nil {
		return
	}
	switch u.NameSource {
	case "englishName":
		if strings.TrimSpace(english) != "" {
			name = english
		}
	case "name":
	default:
		return
	}
	u.DisplayName = name
}

func (u *Fields) Select(job, email, enterprise *Field) {
	if u == nil {
		return
	}
	switch u.Source {
	case "jobNumber":
		job.text = &u.Value
	case "email":
		email.text = &u.Value
	case "enterpriseEmail":
		enterprise.text = &u.Value
	}
	switch u.EmailSource {
	case "email":
		email.profile = &u.Email
	case "enterpriseEmail":
		enterprise.profile = &u.Email
	}
}
