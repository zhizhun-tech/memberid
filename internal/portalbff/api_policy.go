package portalbff

import (
	"context"
	"net/url"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerAPIPolicy(routes routeMux) {
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/api-consent-policy", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetAPIConsentPolicyWithResponse(ctx, p.org, &api.GetAPIConsentPolicyParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/api-consent-policy", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetAPIConsentPolicyJSONRequestBody) (any, error) {
		result, err := s.sdk.SetAPIConsentPolicyWithResponse(ctx, p.org, &api.SetAPIConsentPolicyParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/publisher-domain", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetOIDCPublisherDomainWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.GetOIDCPublisherDomainParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/publisher-domain", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.PublisherDomainChange) (any, error) {
		result, err := s.sdk.SetOIDCPublisherDomainWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.SetOIDCPublisherDomainParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/publisher-domain", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetSAMLPublisherDomainWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.GetSAMLPublisherDomainParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/publisher-domain", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.PublisherDomainChange) (any, error) {
		result, err := s.sdk.SetSAMLPublisherDomainWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.SetSAMLPublisherDomainParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/domains/{domainId}/review", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetDomainReviewWithResponse(ctx, p.org, p.PathValue("domainId"), &api.GetDomainReviewParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/domains/{domainId}/review", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DomainDecision) (any, error) {
		result, err := s.sdk.DecideDomainReviewWithResponse(ctx, p.org, p.PathValue("domainId"), &api.DecideDomainReviewParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/domains", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListOrganizationDomainsWithResponse(ctx, p.org, &api.ListOrganizationDomainsParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/domains", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.StartDomain) (any, error) {
		result, err := s.sdk.StartOrganizationDomainWithResponse(ctx, p.org, &api.StartOrganizationDomainParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/domains/{domainId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DomainOperation) (any, error) {
		result, err := s.sdk.ChangeOrganizationDomainWithResponse(ctx, p.org, p.PathValue("domainId"), &api.ChangeOrganizationDomainParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/api-resources", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListAPIResourcesWithResponse(ctx, p.org, &api.ListAPIResourcesParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		if result.JSON200 == nil {
			return nil, errUnavailable
		}
		list := map[string]any{"items": result.JSON200.Items, "issuer": s.Issuer}
		// Read the issuer's current guide after authorization. A missing or
		// unreachable discovery document must not block resource administration.
		lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if metadata, err := client.Discover(lookup, s.Issuer, s.party.HttpClient()); err == nil {
			if u, err := url.Parse(metadata.ServiceDocumentation); err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" {
				list["serviceDocumentation"] = metadata.ServiceDocumentation
			}
		}
		return list, nil
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/api-resources", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateAPIResourceJSONRequestBody) (any, error) {
		result, err := s.sdk.CreateAPIResourceWithResponse(ctx, p.org, &api.CreateAPIResourceParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/api-resources/{resourceId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetAPIResourceWithResponse(ctx, p.org, p.PathValue("resourceId"), &api.GetAPIResourceParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/api-resources/{resourceId}/lifecycle", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ChangeAPIResourceLifecycleJSONRequestBody) (any, error) {
		result, err := s.sdk.ChangeAPIResourceLifecycleWithResponse(ctx, p.org, p.PathValue("resourceId"), &api.ChangeAPIResourceLifecycleParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PATCH /bff/v1/organizations/{organizationId}/api-resources/{resourceId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.UpdateAPIResourceJSONRequestBody) (any, error) {
		result, err := s.sdk.UpdateAPIResourceWithResponse(ctx, p.org, p.PathValue("resourceId"), &api.UpdateAPIResourceParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/api-resources/{resourceId}/verifiers", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListAPIVerifiersWithResponse(ctx, p.org, p.PathValue("resourceId"), &api.ListAPIVerifiersParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/api-resources/{resourceId}/verifiers", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateAPIVerifierJSONRequestBody) (any, error) {
		result, err := s.sdk.CreateAPIVerifierWithResponse(ctx, p.org, p.PathValue("resourceId"), &api.CreateAPIVerifierParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/api-consents/{clientId}", s.peopleRead([]string{"source", "after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListApplicationConsentsWithResponse(ctx, p.org, p.PathValue("clientId"), &api.ListApplicationConsentsParams{XRequestID: p.id, Source: api.ListApplicationConsentsParamsSource(p.q.Get("source")), After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/api-consents/{clientId}/withdraw", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.WithdrawApplicationConsentJSONRequestBody) (any, error) {
		result, err := s.sdk.WithdrawApplicationConsentWithResponse(ctx, p.org, p.PathValue("clientId"), &api.WithdrawApplicationConsentParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/api-access", s.peopleRead([]string{"q", "authority", "after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListAPIAccessWithResponse(ctx, p.org, &api.ListAPIAccessParams{XRequestID: p.id, Q: p.value("q"), Authority: p.value("authority"), After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/applications/{clientId}/configuration-check", s.peopleRead([]string{"after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.CheckApplicationWithResponse(ctx, p.org, p.PathValue("clientId"), &api.CheckApplicationParams{XRequestID: p.id, After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/api-access/{clientId}", s.peopleRead([]string{"after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListApplicationPermissionsWithResponse(ctx, p.org, p.PathValue("clientId"), &api.ListApplicationPermissionsParams{XRequestID: p.id, After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/api-access/{clientId}/{resourceId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetAPIAccessWithResponse(ctx, p.org, p.PathValue("clientId"), p.PathValue("resourceId"), &api.GetAPIAccessParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/api-access/{clientId}/{resourceId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.PutAPIAccessJSONRequestBody) (any, error) {
		result, err := s.sdk.PutAPIAccessWithResponse(ctx, p.org, p.PathValue("clientId"), p.PathValue("resourceId"), &api.PutAPIAccessParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/api-access/{clientId}/{resourceId}/preview/{memberId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.PreviewMemberAPIAccessJSONRequestBody) (any, error) {
		result, err := s.sdk.PreviewMemberAPIAccessWithResponse(ctx, p.org, p.PathValue("clientId"), p.PathValue("resourceId"), p.member, &api.PreviewMemberAPIAccessParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/api-delegations", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateAPIDelegationJSONRequestBody) (any, error) {
		result, err := s.sdk.CreateAPIDelegationWithResponse(ctx, p.org, &api.CreateAPIDelegationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/api-delegations/{delegationId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetAPIDelegationWithResponse(ctx, p.org, p.PathValue("delegationId"), &api.GetAPIDelegationParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/api-delegations/{delegationId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ReplaceAPIDelegationJSONRequestBody) (any, error) {
		result, err := s.sdk.ReplaceAPIDelegationWithResponse(ctx, p.org, p.PathValue("delegationId"), &api.ReplaceAPIDelegationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
