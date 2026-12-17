package identity

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (input ProviderInput) applyUsernameRule(source *string, reject *bool) bool {
	if *source == "" {
		*source = "none"
	}
	if input.UsernameSource != nil {
		*source = *input.UsernameSource
		if *source == "none" {
			*reject = false
		}
	}
	if input.RejectMissingUsername != nil {
		*reject = *input.RejectMissingUsername
	}
	switch *source {
	case "none":
		return !*reject
	case "jobNumber", "email", "enterpriseEmail":
		return true
	}
	return false
}

type UsernamePreview struct {
	Username string `json:"username,omitempty"`
	Reason   string `json:"usernameIssue,omitempty"`
	Reject   bool   `json:"rejectCreation,omitempty"`
}

func (p Provider) proposedUsername(value string) UsernamePreview {
	if p.UsernameSource == "none" {
		return UsernamePreview{}
	}
	failure := UsernamePreview{Reason: "missing", Reject: p.RejectMissingUsername}
	if value == "" {
		return failure
	}
	failure.Reason = "invalid"
	if p.UsernameSource != "jobNumber" {
		if _, err := normalizeMemberEmail(value); err != nil {
			return failure
		}
		value, _, _ = strings.Cut(value, "@")
	}
	name := CanonicalLoginName(value)
	if !passwordUsername.MatchString(name) {
		return failure
	}
	return UsernamePreview{Username: name}
}

func (p Provider) previewUsername(ctx context.Context, db queryer, org, value string) (UsernamePreview, error) {
	preview := p.proposedUsername(value)
	if preview.Username != "" {
		var taken bool
		err := db.QueryRow(ctx, "SELECT EXISTS(SELECT FROM authentication_factors WHERE type='password' AND organization_id=$1 AND subject=$2)", keyOf[Organization](org), preview.Username).Scan(&taken)
		if err != nil {
			return UsernamePreview{}, err
		}
		if taken {
			return UsernamePreview{Reason: "taken", Reject: p.RejectMissingUsername}, nil
		}
	}
	return preview, nil
}

func UsernameReasonCode(reason string) string {
	switch reason {
	case "missing":
		return "usernameMissing"
	case "invalid":
		return "usernameInvalid"
	case "taken":
		return "usernameTaken"
	}
	return ""
}

type UsernameRejection struct{ Reason string }

func (e *UsernameRejection) Error() string { return "initial username unavailable" }
func (e *UsernameRejection) Unwrap() error { return ErrIneligible }

// Only the new-Member branch calls this function. The unique index arbitrates
// racing claims. Roll back the factor as well as its ID reservation on conflict.
func (p Provider) assignInitialUsername(ctx context.Context, tx pgx.Tx, org, member, value string) (UsernamePreview, error) {
	result := p.proposedUsername(value)
	if result.Username != "" {
		err := pgx.BeginFunc(ctx, tx, func(savepoint pgx.Tx) error {
			_, err := insertLoginBinding(ctx, savepoint, org, member, result.Username)
			return err
		})
		if errors.Is(err, ErrPasswordUsernameTaken) {
			result = UsernamePreview{Reason: "taken", Reject: p.RejectMissingUsername}
		} else if err != nil {
			return UsernamePreview{}, err
		}
	}
	if result.Reject {
		return result, &UsernameRejection{result.Reason}
	}
	return result, nil
}
