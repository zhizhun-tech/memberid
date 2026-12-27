package identity

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrNotFound               = errors.New("identity record not found")
	ErrConflict               = errors.New("identity binding or identifier conflict")
	ErrStaleVerification      = fmt.Errorf("verification state changed: %w", ErrConflict)
	ErrIneligible             = errors.New("identity is not eligible")
	ErrMemberCreationDisabled = fmt.Errorf("%w: automatic Member creation disabled", ErrIneligible)
	ErrSchemaRequired         = errors.New("initialize an empty MemberID database first")
	ErrDatabaseNotEmpty       = errors.New("database contains existing objects; initialization refused")
)

type Organization struct {
	AdministratorStatus      *AdministratorStatus `json:"administratorStatus,omitempty"`
	lifecycleRevision        int64
	ID                       string    `json:"id"`
	DisplayName              string    `json:"displayName"`
	Status                   string    `json:"status"`
	AllowSelfServiceUsername bool      `json:"allowSelfServiceUsername"`
	CreatedAt                time.Time `json:"createdAt"`
	UpdatedAt                time.Time `json:"updatedAt"`
}

type Member struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organizationId"`
	DisplayName    string    `json:"displayName"`
	Status         string    `json:"status"`
	BlockSources   []string  `json:"blockSources"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

type Factor struct {
	ID             string    `json:"id"`
	Type           string    `json:"type"`
	OrganizationID string    `json:"organizationId,omitempty"`
	ProviderID     string    `json:"providerId,omitempty"`
	Subject        string    `json:"subject"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

type Binding struct {
	ID             string     `json:"id"`
	MemberID       string     `json:"memberId"`
	OrganizationID string     `json:"organizationId"`
	FactorID       string     `json:"authenticationFactorId"`
	FactorType     string     `json:"factorType"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"createdAt"`
	RevokedAt      *time.Time `json:"revokedAt"`
}

func validText(value string, maximum int) bool {
	return utf8.ValidString(value) && strings.TrimSpace(value) != "" &&
		utf8.RuneCountInString(value) <= maximum &&
		strings.IndexFunc(value, unicode.IsControl) == -1
}

func validFactorType(kind string) bool {
	return kind == "phone" || kind == "dingtalk" || kind == "feishu" || kind == "password"
}
