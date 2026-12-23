package contracts

import (
	"net/http"
	"strings"
)

// ManagementBodyLimit applies to both the public API and its BFF routes.
func ManagementBodyLimit(r *http.Request) int64 {
	const standard = 32 << 10
	// Allow 64 descriptions of 256 characters even with JSON surrogate
	// pairs (12 bytes each), plus names, UUIDs and the other scope fields.
	const resource = 256 << 10
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 6 || (parts[1] != "api" && parts[1] != "bff") || parts[2] != "v1" ||
		parts[3] != "organizations" || parts[5] != "api-resources" {
		return standard
	}
	if r.Method == http.MethodPost && len(parts) == 6 || r.Method == http.MethodPatch && len(parts) == 7 {
		return resource
	}
	return standard
}
