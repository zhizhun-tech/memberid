// Package directory contains shared DingTalk and Feishu transport and field handling.
package directory

import "encoding/json"

// A selected field must occur once and contain a string. Malformed optional
// values must not turn a valid membership check into a provider outage.
type Field struct {
	dst  *string
	seen bool
}

func (f *Field) UnmarshalJSON(raw []byte) error {
	if f.dst == nil {
		return nil
	}
	if f.seen || json.Unmarshal(raw, f.dst) != nil {
		*f.dst = ""
	}
	f.seen = true
	return nil
}

type Username struct {
	Source string
	Value  string
}

func (u *Username) Select(job, email, enterprise *Field) {
	if u == nil {
		return
	}
	switch u.Source {
	case "jobNumber":
		job.dst = &u.Value
	case "email":
		email.dst = &u.Value
	case "enterpriseEmail":
		enterprise.dst = &u.Value
	}
}
