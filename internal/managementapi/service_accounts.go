package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) registerServiceAccounts(prefix string) {
	policies := prefix + "/organizations/{organizationId}/continuing-delegations"
	s.routes.HandleFunc("GET "+policies, func(w http.ResponseWriter, r *http.Request) {
		items, err := s.management.ContinuingPolicies(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"))
		Respond(w, map[string]any{"items": items}, err)
	})
	s.routes.HandleFunc("POST "+policies, func(w http.ResponseWriter, r *http.Request) {
		var input identity.ContinuingPolicyInput
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.ProposeContinuingPolicy(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), input)
		Respond(w, result, err)
	})
	s.routes.HandleFunc("PUT "+policies+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		var input identity.ContinuingDecision
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.DecideContinuingPolicy(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("id"), input)
		Respond(w, result, err)
	})
	s.routes.HandleFunc("GET "+prefix+"/organizations/{organizationId}/service-activity/{id}", func(w http.ResponseWriter, r *http.Request) {
		result, err := s.management.ServiceActivity(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("id"))
		Respond(w, result, err)
	})
	enrollments := prefix + "/organizations/{organizationId}/service-enrollments/{id}"
	enroll := func(w http.ResponseWriter, r *http.Request) {
		var input *identity.ServiceEnrollmentChange
		if r.Method == http.MethodPost {
			input = new(identity.ServiceEnrollmentChange)
			if !management.DecodeRequest(w, r, input) {
				return
			}
		}
		result, err := s.management.ServiceEnrollment(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("id"), input)
		Respond(w, result, err)
	}
	s.routes.HandleFunc("GET "+enrollments, enroll)
	s.routes.HandleFunc("POST "+enrollments, enroll)
	grants := prefix + "/organizations/{organizationId}/service-grants/{id}/{resourceId}"
	grant := func(w http.ResponseWriter, r *http.Request) {
		var input *identity.ServiceGrantChange
		if r.Method == http.MethodPut {
			input = new(identity.ServiceGrantChange)
			if !management.DecodeRequest(w, r, input) {
				return
			}
		}
		result, err := s.management.ServiceGrant(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("id"), r.PathValue("resourceId"), input)
		Respond(w, result, err)
	}
	s.routes.HandleFunc("GET "+grants, grant)
	s.routes.HandleFunc("PUT "+grants, grant)
	batches := prefix + "/organizations/{organizationId}/service-grant-batches/{resourceId}"
	batch := func(w http.ResponseWriter, r *http.Request) {
		var input identity.ServiceGrantBatchInput
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.ServiceGrantBatch(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("resourceId"), r.PathValue("id"), input)
		Respond(w, result, err)
	}
	s.routes.HandleFunc("POST "+batches, batch)
	s.routes.HandleFunc("PUT "+batches+"/{id}", batch)
	s.routes.HandleFunc("GET "+batches+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		result, err := s.management.ServiceGrantBatchReceipt(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("resourceId"), r.PathValue("id"))
		Respond(w, result, err)
	})
	collection := prefix + "/organizations/{organizationId}/service-accounts"
	item := collection + "/{serviceAccountId}"
	for _, path := range []string{
		prefix + "/organizations/{organizationId}/oidc-applications/{clientId}/service-keys",
		item + "/service-keys",
	} {
		handler := func(w http.ResponseWriter, r *http.Request) {
			var input *identity.ServiceKeyChange
			if r.Method == http.MethodPost {
				input = new(identity.ServiceKeyChange)
				if !management.DecodeRequest(w, r, input) {
					return
				}
			}
			result, err := s.management.ServiceKeys(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("serviceAccountId"), input)
			Respond(w, result, err)
		}
		s.routes.HandleFunc("GET "+path, handler)
		s.routes.HandleFunc("POST "+path, handler)
	}
	for _, path := range []string{
		prefix + "/organizations/{organizationId}/application-identities/{clientId}/service-access",
		item + "/hosts/{clientId}",
	} {
		s.routes.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			result, err := s.management.ServiceAccess(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("serviceAccountId"))
			Respond(w, result, err)
		})
		s.routes.HandleFunc("PUT "+path, func(w http.ResponseWriter, r *http.Request) {
			var input identity.ServiceAccessChange
			if !management.DecodeRequest(w, r, &input) {
				return
			}
			result, err := s.management.SetServiceAccess(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("serviceAccountId"), input)
			Respond(w, result, err)
		})
	}
	s.routes.HandleFunc("GET "+collection, func(w http.ResponseWriter, r *http.Request) {
		q := groupQuery(w, r, false)
		if q == nil {
			return
		}
		result, err := s.management.ServiceAccounts(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), q.Get("after"), 50)
		Respond(w, result, err)
	})
	s.routes.HandleFunc("GET "+item, func(w http.ResponseWriter, r *http.Request) {
		result, err := s.management.ServiceAccount(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("serviceAccountId"))
		Respond(w, result, err)
	})
	s.routes.HandleFunc("POST "+collection, func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			DisplayName string `json:"displayName"`
			CreationKey string `json:"creationKey"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.CreateServiceAccount(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), input.DisplayName, input.CreationKey)
		Respond(w, result, err)
	})
	s.routes.HandleFunc("PATCH "+item, func(w http.ResponseWriter, r *http.Request) {
		var input identity.ServiceAccountChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.UpdateServiceAccount(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("serviceAccountId"), input)
		Respond(w, result, err)
	})
}
