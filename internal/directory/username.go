// Package directory contains shared DingTalk and Feishu transport and field handling.
package directory

import (
	"encoding/json"
	"slices"
	"strconv"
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

func Optional(value **string) Field { return Field{profile: value} }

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
	FailureReason                              string
	DeniedFields                               []string
	Source, Value                              string
	Revision                                   int64
	Started                                    time.Time
	NameSource, DisplayName                    string
	EmailSource                                string
	Email                                      *string
	WorkFields                                 []string
	EmployeeID, Department, JobTitle, HireDate *string
}

func WorkKeys() []string { return []string{"employeeId", "department", "jobTitle", "employeeHireDate"} }

func (u *Fields) Wants(key string) bool { return u != nil && slices.Contains(u.WorkFields, key) }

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
	if u.Wants("employeeId") {
		job.profile = &u.EmployeeID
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

// HireTimestamp reads the unit defined by the provider. A missing, null or
// malformed timestamp is not an instruction to erase an existing date.
func HireTimestamp(raw json.RawMessage, unit time.Duration) *string {
	if string(raw) == `""` {
		return new("")
	}
	var n json.Number
	if json.Unmarshal(raw, &n) != nil || n == "" {
		return nil
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil {
		return nil
	}
	if v == 0 {
		return new("")
	}
	at := time.Unix(v, 0)
	if unit == time.Millisecond {
		at = time.UnixMilli(v)
	}
	if at.UTC().Year() < 1 || at.UTC().Year() > 9999 {
		return nil
	}
	return new(at.UTC().Format(time.RFC3339Nano))
}
