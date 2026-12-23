package config

import (
	"fmt"
	"time"
)

// Keep completed request IDs until even a link issued under the longest
// previous configuration can no longer be presented.
const MaxLoginLifetime = time.Hour

type LoginTimeoutMinutes struct {
	CLI               int `json:"cli,omitempty"`
	Browser           int `json:"browser,omitempty"`
	SMS               int `json:"sms,omitempty"`
	DingTalk          int `json:"dingTalk,omitempty"`
	Feishu            int `json:"feishu,omitempty"`
	AuthorizationCode int `json:"authorizationCode,omitempty"`
}

func (m LoginTimeoutMinutes) validate() error {
	for name, minutes := range map[string]int{
		"cli": m.CLI, "browser": m.Browser, "sms": m.SMS,
		"dingTalk": m.DingTalk, "feishu": m.Feishu, "authorizationCode": m.AuthorizationCode,
	} {
		limit := int(MaxLoginLifetime / time.Minute)
		if name == "sms" || name == "authorizationCode" {
			limit = 10
		}
		if minutes < 0 || minutes > limit {
			return fmt.Errorf("loginTimeoutMinutes.%s must be between 1 and %d or zero for the default", name, limit)
		}
	}
	return nil
}

func (m LoginTimeoutMinutes) WithDefaults() LoginTimeoutMinutes {
	if m.CLI == 0 {
		m.CLI = 60
	}
	if m.Browser == 0 {
		m.Browser = 60
	}
	if m.SMS == 0 {
		m.SMS = 10
	}
	if m.DingTalk == 0 {
		m.DingTalk = 60
	}
	if m.Feishu == 0 {
		m.Feishu = 60
	}
	if m.AuthorizationCode == 0 {
		m.AuthorizationCode = 5
	}
	return m
}
