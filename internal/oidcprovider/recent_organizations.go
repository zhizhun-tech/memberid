package oidcprovider

import (
	"encoding/json"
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

func (service *Service) writeRecentOrganizations(w http.ResponseWriter, ids []string) error {
	if len(ids) == 0 {
		service.cookie(w, "recent_organizations", "", -time.Second)
		return nil
	}
	// An unavailable preference must never block login.
	value, err := service.protocol.Crypto().Encrypt("recent-organizations:" + service.configuration.Issuer + " " + strings.Join(ids, " "))
	if err == nil {
		service.cookie(w, "recent_organizations", value, service.browserSSOLifetime)
	}
	return err
}

// Only the page that removed the shortcuts holds this short-lived receipt.
// A subsequent sign-in or edit in another tab takes precedence over undo.
type recentRemoval struct {
	Before []string
	Forget string
	CSRF   string
	Until  time.Time
}

func (change recentRemoval) remaining() []string {
	if change.Forget == "all" {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(change.Before), func(id string) bool { return id == change.Forget })
}

func (service *Service) editRecentOrganizations(w http.ResponseWriter, r *http.Request, request *authorizationRequest) {
	ids := service.recentOrganizationIDs(r)
	const prefix = "recent-removal:"
	var change recentRemoval
	if r.PostForm.Has("undo") {
		plain, err := service.protocol.Crypto().Decrypt(r.PostForm.Get("undo"))
		data, ok := strings.CutPrefix(plain, prefix)
		if err != nil || !ok || json.Unmarshal([]byte(data), &change) != nil ||
			!sameSecret(change.CSRF, request.CSRF) || !service.now().Before(change.Until) || !slices.Equal(ids, change.remaining()) {
			http.Error(w, "Recent organizations changed or undo expired.", http.StatusConflict)
			return
		}
		if err := service.writeRecentOrganizations(w, change.Before); err != nil {
			http.Error(w, "Could not restore recent organizations.", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	change = recentRemoval{Before: ids, Forget: r.PostForm.Get("forget"), CSRF: request.CSRF, Until: service.now().Add(8 * time.Second)}
	if change.Forget != "all" && !slices.Contains(ids, change.Forget) {
		http.Error(w, "Recent organizations changed.", http.StatusConflict)
		return
	}
	var receipt string
	if r.Header.Get("Accept") == "application/json" {
		data, err := json.Marshal(change)
		if err == nil {
			receipt, err = service.protocol.Crypto().Encrypt(prefix + string(data))
		}
		if err != nil {
			http.Error(w, "Could not update recent organizations.", http.StatusServiceUnavailable)
			return
		}
	}
	if err := service.writeRecentOrganizations(w, change.remaining()); err != nil {
		http.Error(w, "Could not update recent organizations.", http.StatusServiceUnavailable)
		return
	}
	if receipt != "" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"undo": receipt})
		return
	}
	target := requestLoginURL(request)
	if request.ClientID == "" {
		target = "/login"
		if request.Fresh {
			target += "?reauth=1"
		}
	}
	http.Redirect(w, r, target+"#entry", http.StatusSeeOther)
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
