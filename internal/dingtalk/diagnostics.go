package dingtalk

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strings"
)

// responseInfo is local to one HTTP call. Only validated fields may reach logs.
type responseInfo struct {
	status    int
	code      string
	requestID string
	timeout   bool
}

func (info responseInfo) failure(operation DirectoryOperation, cause error) *DirectoryError {
	return &DirectoryError{Operation: operation, Cause: cause, info: info}
}

var requestIDPattern = regexp.MustCompile(`(?i)^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$`)

func safeRequestID(header string, modern, legacy json.RawMessage, data []byte, inputs ...string) string {
	id := header
	var bodyID string
	if len(modern) > 0 {
		_ = json.Unmarshal(modern, &bodyID)
	} else if len(legacy) > 0 {
		_ = json.Unmarshal(legacy, &bodyID)
	}
	if id == "" {
		id = bodyID
	}
	if !requestIDPattern.MatchString(id) || !strings.ContainsAny(id, "abcdefABCDEF") {
		return ""
	}
	lower := strings.ToLower(id)
	for _, input := range inputs {
		if strings.Contains(strings.ToLower(input), lower) {
			return ""
		}
	}
	// A token or employee ID can have the same shape. Reject an ID repeated
	// outside its own field, including escaped JSON strings.
	allowed := 0
	if strings.EqualFold(id, bodyID) {
		allowed = 1
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return id
		}
		if err != nil {
			return ""
		}
		if value, ok := token.(string); ok && strings.Contains(strings.ToLower(value), lower) {
			allowed--
			if allowed < 0 {
				return ""
			}
		}
	}
}

func providerCode(code json.RawMessage) string {
	switch string(code) {
	case `"unauthorized.client"`, `"invalid.client"`, `"Forbidden.AccessDenied.AccessTokenPermissionDenied"`:
		return strings.Trim(string(code), `"`)
	}
	return ""
}

func legacyProviderError(raw json.RawMessage) (string, error) {
	var number json.Number
	if json.Unmarshal(raw, &number) == nil {
		switch number.String() {
		case "60011":
			return number.String(), ErrDirectoryPermission
		case "90002", "90005", "90006", "90008", "90010", "90014", "90018", "90019":
			return number.String(), ErrRateLimited
		}
	}
	return "", nil
}

// LogFailure returns the only diagnostic identifier intended for the caller.
// Never log the error itself, provider text, request headers, URL or payload.
func (e *DirectoryError) LogFailure() string {
	ref := rand.Text()
	reason := "unavailable"
	switch {
	case e.info.timeout:
		reason = "timeout"
	case errors.Is(e, ErrRateLimited):
		reason = "rate_limited"
	case errors.Is(e, ErrDirectoryPermission):
		reason = "permission_denied"
	case errors.Is(e, ErrAuthorizationDenied):
		reason = "authorization_denied"
	}
	attrs := []slog.Attr{
		slog.String("requestReference", ref),
		slog.String("operation", string(e.Operation)),
		slog.String("reason", reason),
	}
	if e.info.status != 0 {
		attrs = append(attrs, slog.Int("httpStatus", e.info.status))
	}
	if e.info.code != "" {
		attrs = append(attrs, slog.String("providerCode", e.info.code))
	}
	if e.info.requestID != "" {
		attrs = append(attrs, slog.String("providerRequestId", e.info.requestID))
	}
	slog.LogAttrs(context.Background(), slog.LevelWarn, "DingTalk directory request failed", attrs...)
	return ref
}
