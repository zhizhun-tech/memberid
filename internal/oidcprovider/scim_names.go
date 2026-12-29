package oidcprovider

import (
	"encoding/json"
	"net/http"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

const (
	scimNamesRequest  = "https://github.com/zhizhun-tech/memberid#DisplayNameLookupRequest-2.0"
	scimNamesResponse = "https://github.com/zhizhun-tech/memberid#DisplayNameLookupResponse-2.0"
)

// Bound the submitted array before deduplication. Use the same distinct IDs
// for rate accounting and the query, even when none of them are visible.
func parseDisplayNameIDs(data []byte) []pgtype.UUID {
	var request struct {
		Schemas []string `json:"schemas"`
		IDs     []string `json:"ids"`
	}
	if !utf8.Valid(data) || !exactObject(data, []string{"schemas", "ids"}) || json.Unmarshal(data, &request) != nil ||
		len(request.Schemas) != 1 || request.Schemas[0] != scimNamesRequest ||
		len(request.IDs) < 1 || len(request.IDs) > maxSCIMPage {
		return nil
	}
	seen := make(map[pgtype.UUID]bool, len(request.IDs))
	ids := make([]pgtype.UUID, 0, len(request.IDs))
	for _, value := range request.IDs {
		id := identity.ParseResourceUUID(value)
		if !id.Valid {
			return nil
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Service) scimDisplayNames(r *http.Request, tx pgx.Tx, access identity.SCIMAccess, body scimPayload) (any, error) {
	items, err := identity.SCIMDisplayNames(r.Context(), tx, access, body.nameIDs)
	if err != nil {
		return nil, err
	}
	return map[string]any{"schemas": []string{scimNamesResponse}, "items": items}, nil
}
