package oidcprovider

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

type recentOrganization struct {
	ID, Name, Suffix string
}

// This cookie contains only shortcuts. It is independent of the browser's
// sign-in inventory and cannot select a Member or authorize an operation.
func (service *Service) recentOrganizationIDs(r *http.Request) []string {
	value := service.cookieValue(r, "recent_organizations")
	if value == "" {
		return nil
	}
	plain, err := service.protocol.Crypto().Decrypt(value)
	ids, ok := strings.CutPrefix(plain, "recent-organizations:"+service.configuration.Issuer+" ")
	if err != nil || !ok {
		return nil
	}
	return strings.Fields(ids)
}

func (service *Service) writeRecentOrganizations(w http.ResponseWriter, ids []string) {
	if len(ids) == 0 {
		service.cookie(w, "recent_organizations", "", -time.Second)
		return
	}
	// An unavailable preference must never block login.
	value, err := service.protocol.Crypto().Encrypt("recent-organizations:" + service.configuration.Issuer + " " + strings.Join(ids, " "))
	if err == nil {
		service.cookie(w, "recent_organizations", value, service.browserSSOLifetime)
	}
}

func (service *Service) rememberOrganization(w http.ResponseWriter, r *http.Request, request *authorizationRequest) {
	id := request.OrganizationID
	if id == "" || slices.Contains(request.prompts(), "none") {
		return
	}
	ids := service.recentOrganizationIDs(r)
	ids = slices.DeleteFunc(ids, func(old string) bool { return old == id })
	// Budget 2 KiB for the unencoded list of canonical organization IDs.
	ids = append([]string{id}, ids...)
	service.writeRecentOrganizations(w, ids[:min(len(ids), 2048/(len(id)+1))])
}

func (service *Service) recentOrganizations(r *http.Request) []recentOrganization {
	ids := service.recentOrganizationIDs(r)
	if len(ids) == 0 {
		return nil
	}
	// Resolve current labels in one read. Never follow a reassigned slug.
	rows, err := service.store.Database().Query(r.Context(), `
		SELECT o.id, o.display_name, coalesce(s.slug, o.id::text)
		FROM unnest($1::uuid[]) WITH ORDINALITY AS recent(id, position)
		JOIN organizations o ON o.id=recent.id AND o.status='enabled'
		LEFT JOIN organization_login_slugs s ON s.organization_id=o.id
		ORDER BY recent.position`, identity.ParseKeys[identity.Organization](ids))
	if err != nil {
		return nil
	}
	defer rows.Close()
	var result []recentOrganization
	for rows.Next() {
		var org recentOrganization
		if err := rows.Scan(identity.ScanKey[identity.Organization](&org.ID), &org.Name, &org.Suffix); err != nil {
			return nil
		}
		result = append(result, org)
	}
	if rows.Err() != nil {
		return nil
	}
	return result
}
