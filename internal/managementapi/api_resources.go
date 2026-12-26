package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) registerAPIResourceRoutes(prefix, issuer string) {
	// A pending proposal has no approvals yet. Return an empty array even
	// when there are no rows to scan.
	project := func(d identity.APIDelegation) identity.APIDelegation {
		if prefix == "/api/v1" && d.ApprovedBy == nil {
			d.ApprovedBy = []string{}
		}
		return d
	}
	proposals := prefix + "/organizations/{organizationId}/api-delegations"
	delegation := proposals + "/{delegationId}"
	s.routes.HandleFunc("POST "+proposals, func(w http.ResponseWriter, r *http.Request) {
		var input identity.DelegationInput
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		out, err := s.management.ProposeDelegation(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), input)
		Respond(w, project(out), err)
	})
	s.routes.HandleFunc("GET "+delegation, func(w http.ResponseWriter, r *http.Request) {
		out, err := s.management.APIDelegation(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("delegationId"))
		Respond(w, project(out), err)
	})
	s.routes.HandleFunc("PUT "+delegation, func(w http.ResponseWriter, r *http.Request) {
		var input identity.DelegationDecision
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		org := r.PathValue("organizationId")
		secret := config.RandomSecret()
		out, err := s.management.DecideDelegation(r.Context(), management.RequestPrincipal(r), org, r.PathValue("delegationId"), input, config.SecretHash(secret))
		w.Header().Set("Cache-Control", "no-store")
		if err == nil && input.Operation == "approve" && org == out.Source.OwnerOrganizationID && out.ServiceActor == nil {
			Respond(w, struct {
				identity.APIDelegation
				ActorClientID string `json:"actorClientId"`
				Secret        string `json:"secret"`
			}{out, out.ActorClientID(), secret}, nil)
			return
		}
		Respond(w, project(out), err)
	})
	policy := prefix + "/organizations/{organizationId}/api-consent-policy"
	s.routes.HandleFunc("GET "+policy, func(w http.ResponseWriter, r *http.Request) {
		result, err := s.management.APIConsentPolicy(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), nil)
		Respond(w, result, err)
	})
	s.routes.HandleFunc("PUT "+policy, func(w http.ResponseWriter, r *http.Request) {
		var input identity.APIConsentPolicyChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.APIConsentPolicy(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), &input)
		Respond(w, result, err)
	})
	consents := prefix + "/organizations/{organizationId}/api-consents/{clientId}"
	s.routes.HandleFunc("GET "+consents, management.WithQuery(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		result, err := s.management.ApplicationConsents(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), q.Get("source"), q.Get("after"))
		w.Header().Set("Cache-Control", "no-store")
		Respond(w, result, err)
	}, "source", "after"))
	s.routes.HandleFunc("POST "+consents+"/withdraw", func(w http.ResponseWriter, r *http.Request) {
		var input identity.ConsentWithdrawal
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		err := s.management.WithdrawApplicationConsent(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), input)
		Respond(w, map[string]bool{"saved": true}, err)
	})
	s.routes.HandleFunc("GET "+prefix+"/organizations/{organizationId}/applications/{clientId}/configuration-check", management.WithQuery(func(w http.ResponseWriter, r *http.Request) {
		report, err := s.management.CheckApplication(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.URL.Query().Get("after"))
		Respond(w, report, err)
	}, "after"))
	inventory := prefix + "/organizations/{organizationId}/api-access"
	s.routes.HandleFunc("GET "+inventory, management.WithQuery(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		page, err := s.management.ListAPIAccess(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), q.Get("q"), q.Get("authority"), q.Get("after"))
		Respond(w, page, err)
	}, "q", "authority", "after"))
	permissions := inventory + "/{clientId}"
	s.routes.HandleFunc("GET "+permissions, management.WithQuery(func(w http.ResponseWriter, r *http.Request) {
		page, err := s.management.ApplicationPermissions(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.URL.Query().Get("after"))
		Respond(w, page, err)
	}, "after"))
	access := permissions + "/{resourceId}"
	s.routes.HandleFunc("GET "+access, func(w http.ResponseWriter, r *http.Request) {
		review, err := s.management.APIAccess(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("resourceId"))
		Respond(w, review, err)
	})
	s.routes.HandleFunc("POST "+access+"/preview/{memberId}", func(w http.ResponseWriter, r *http.Request) {
		var input identity.APIAccessChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		preview, err := s.management.PreviewAPIAccess(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("resourceId"), r.PathValue("memberId"), input)
		Respond(w, preview, err)
	})
	s.routes.HandleFunc("PUT "+access, func(w http.ResponseWriter, r *http.Request) {
		var input identity.APIAccessChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		err := s.management.SetAPIAccess(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("resourceId"), input)
		Respond(w, map[string]bool{"saved": true}, err)
	})
	collection := prefix + "/organizations/{organizationId}/api-resources"
	item := collection + "/{resourceId}"
	verifiers := item + "/verifiers"
	s.routes.HandleFunc("GET "+verifiers, func(w http.ResponseWriter, r *http.Request) {
		items, err := s.management.APIVerifiers(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("resourceId"))
		Respond(w, map[string]any{"items": items}, err)
	})
	s.routes.HandleFunc("POST "+verifiers, func(w http.ResponseWriter, r *http.Request) {
		var in identity.APIVerifierChange
		if !management.DecodeRequest(w, r, &in) {
			return
		}
		var secret, hash string
		if in.Operation == "issue" || in.Operation == "stage" {
			secret = config.RandomSecret()
			hash = config.SecretHash(secret)
		}
		v, err := s.management.SetAPIVerifier(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("resourceId"), in, hash)
		w.Header().Set("Cache-Control", "no-store")
		Respond(w, struct {
			identity.APIVerifier
			Secret string `json:"secret,omitempty"`
		}{v, secret}, err)
	})
	s.routes.HandleFunc("GET "+collection, func(w http.ResponseWriter, r *http.Request) {
		resources, err := s.management.APIResources(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"))
		Respond(w, map[string]any{"items": resources}, err)
	})
	s.routes.HandleFunc("GET "+item, func(w http.ResponseWriter, r *http.Request) {
		resource, err := s.management.APIResource(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("resourceId"))
		Respond(w, resource, err)
	})
	s.routes.HandleFunc("POST "+collection, func(w http.ResponseWriter, r *http.Request) {
		var input identity.APIResourceInput
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		resource, err := s.management.CreateAPIResource(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), issuer, input)
		Respond(w, resource, err)
	})
	s.routes.HandleFunc("POST "+item+"/lifecycle", func(w http.ResponseWriter, r *http.Request) {
		var input identity.APIResourceOperation
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		receipt, err := s.management.ChangeAPIResourceLifecycle(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("resourceId"), input)
		Respond(w, receipt, err)
	})
	s.routes.HandleFunc("PATCH "+item, func(w http.ResponseWriter, r *http.Request) {
		var input identity.APIResourceChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		resource, err := s.management.UpdateAPIResource(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("resourceId"), issuer, input)
		Respond(w, resource, err)
	})
}
