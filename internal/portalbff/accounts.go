package portalbff

import (
	"crypto/rand"
	"crypto/subtle"
	"net/http"

	"github.com/google/uuid"
	"github.com/zhizhun-tech/memberid/internal/contracts/generated/bff"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
)

// The selection token can only switch a saved account. It remains usable
// when the active grant is gone, without authorizing any management request.
func (s *Service) savedAccounts(r *http.Request) ([]portalstore.Session, string, string, error) {
	accounts, err := s.store.Accounts(r.Context(), readCookie(r, sessionCookie))
	if err != nil {
		return nil, "", "", err
	}
	if len(accounts) == 0 {
		return nil, "", "", portalstore.ErrSession
	}
	var source string
	for _, a := range accounts {
		if a.Issuer != s.Issuer || a.ClientID != s.ClientID || !validID(a.OrganizationID) || !validID(a.Subject) {
			return nil, "", "", portalstore.ErrSession
		}
		if a.Active {
			source = a.GrantID
		}
	}
	return accounts, source, actionBinding(r, "accounts/"+source), nil
}

func matchesAccount(a portalstore.Session, me *api.Administrator) bool {
	return me.MemberID == a.Subject && me.OrganizationID == a.OrganizationID && me.SourceGrantID == a.GrantID && a.ServerTime.Before(me.GrantExpiresAt)
}

func (s *Service) accounts(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.ContentLength != 0 {
		failure(w, errInput)
		return
	}
	if origin := r.Header.Values("Origin"); len(origin) > 0 && (len(origin) != 1 || origin[0] != s.Origin) {
		failure(w, errCSRF)
		return
	}
	saved, _, csrf, err := s.savedAccounts(r)
	if err != nil {
		failure(w, err)
		return
	}
	result := bff.PortalAccounts{Csrf: csrf, Items: []bff.PortalAccount{}}
	for _, a := range saved {
		name := a.DisplayName
		var organizationName *string
		check := a.RotatingSince != nil || !a.AccessExpiresAt.After(a.ServerTime)
		if !check {
			me, err := s.me(r.Context(), a.Access, w.Header().Get("X-Request-ID"))
			if err != nil {
				status, _ := classify(err)
				if status == 401 || status == 403 {
					continue
				}
				failure(w, err)
				return
			}
			if !matchesAccount(a, me) {
				continue
			}
			name = me.DisplayName
			organizationName = me.OrganizationName
		} else if a.RotatingSince == nil && !a.CanRefresh {
			continue
		}
		result.Items = append(result.Items, bff.PortalAccount{
			MemberID: uuid.MustParse(a.Subject), OrganizationID: uuid.MustParse(a.OrganizationID),
			DisplayName: name, OrganizationName: organizationName, Active: a.Active, NeedsCheck: check,
		})
	}
	respond(w, result)
}

func (s *Service) activate(w http.ResponseWriter, r *http.Request) {
	var member string
	if !field(w, r, "memberId", &member) || !validID(member) {
		failure(w, errInput)
		return
	}
	saved, source, csrf, err := s.savedAccounts(r)
	if err != nil {
		failure(w, err)
		return
	}
	origin, token := r.Header.Values("Origin"), r.Header.Values("X-CSRF-Token")
	if len(origin) != 1 || origin[0] != s.Origin || len(token) != 1 || subtle.ConstantTimeCompare([]byte(token[0]), []byte(csrf)) != 1 {
		failure(w, errCSRF)
		return
	}
	secret := readCookie(r, sessionCookie)
	for _, a := range saved {
		if a.Subject != member || a.Active {
			continue
		}
		ctx := r.Context()
		target, err := s.access(ctx, secret, a, true)
		if err != nil {
			failure(w, err)
			return
		}
		me, err := s.me(ctx, target.Access, w.Header().Get("X-Request-ID"))
		if err != nil {
			failure(w, err)
			return
		}
		if !matchesAccount(target, me) {
			break
		}
		next := rand.Text()
		if err := s.store.Activate(ctx, secret, next, source, target); err != nil {
			failure(w, err)
			return
		}
		s.cookie(w, sessionCookie, next)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	problem(w, 403, "ineligible_identity")
}
