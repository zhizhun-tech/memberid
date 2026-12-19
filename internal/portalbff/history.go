package portalbff

import (
	"context"
	"regexp"
	"strconv"
	"time"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

var eventID = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,128}$")

func (p peopleRequest) eventTime(name string) (*time.Time, error) {
	if !p.q.Has(name) {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, p.q.Get(name))
	if err != nil {
		return nil, errInput
	}
	return &t, nil
}

func (s *Service) registerHistory(routes routeMux) {
	routes.HandleFunc("GET /bff/v1/events", s.peopleRead([]string{"organizationId", "memberId", "groupId", "action", "before"}, func(ctx context.Context, p peopleRequest) (any, error) {
		var before *int64
		if p.q.Has("before") {
			n, err := strconv.ParseInt(p.q.Get("before"), 10, 64)
			if err != nil || n < 1 {
				return nil, errInput
			}
			before = &n
		}
		result, err := s.sdk.ListManagementEventsWithResponse(ctx, &api.ListManagementEventsParams{XRequestID: p.id,
			OrganizationID: p.value("organizationId"),
			MemberID:       p.value("memberId"),
			GroupID:        p.value("groupId"),
			Action:         optionalPeople[api.ListManagementEventsParamsAction](p.q.Get("action")),
			Before:         before,
		})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/authentication-events", s.peopleRead([]string{"type", "outcome", "method", "memberId", "clientId", "grantId", "requestId", "interactionId", "from", "to", "after", "limit"}, func(ctx context.Context, p peopleRequest) (any, error) {
		from, err := p.eventTime("from")
		if err != nil {
			return nil, err
		}
		to, err := p.eventTime("to")
		if err != nil {
			return nil, err
		}
		result, err := s.sdk.ListAuthenticationEventsWithResponse(ctx, &api.ListAuthenticationEventsParams{XRequestID: p.id,
			Type:          optionalPeople[api.ListAuthenticationEventsParamsType](p.q.Get("type")),
			Outcome:       optionalPeople[api.ListAuthenticationEventsParamsOutcome](p.q.Get("outcome")),
			Method:        optionalPeople[api.ListAuthenticationEventsParamsMethod](p.q.Get("method")),
			MemberID:      p.value("memberId"),
			ClientID:      p.value("clientId"),
			GrantID:       p.value("grantId"),
			RequestID:     p.value("requestId"),
			InteractionID: p.value("interactionId"),
			From:          from, To: to, After: p.value("after"),
			Limit: p.limit,
		})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/authentication-events/{eventId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		if !eventID.MatchString(p.PathValue("eventId")) || p.PathValue("eventId") == "." || p.PathValue("eventId") == ".." {
			return nil, errInput
		}
		result, err := s.sdk.GetAuthenticationEventWithResponse(ctx, p.PathValue("eventId"),
			&api.GetAuthenticationEventParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/authentication-events", s.peopleRead([]string{"type", "outcome", "method", "memberId", "clientId", "grantId", "requestId", "interactionId", "from", "to", "after", "limit"}, func(ctx context.Context, p peopleRequest) (any, error) {
		from, err := p.eventTime("from")
		if err != nil {
			return nil, err
		}
		to, err := p.eventTime("to")
		if err != nil {
			return nil, err
		}
		result, err := s.sdk.ListOrganizationAuthenticationEventsWithResponse(ctx, p.org, &api.ListOrganizationAuthenticationEventsParams{XRequestID: p.id,
			Type:          optionalPeople[api.ListOrganizationAuthenticationEventsParamsType](p.q.Get("type")),
			Outcome:       optionalPeople[api.ListOrganizationAuthenticationEventsParamsOutcome](p.q.Get("outcome")),
			Method:        optionalPeople[api.ListOrganizationAuthenticationEventsParamsMethod](p.q.Get("method")),
			MemberID:      p.value("memberId"),
			ClientID:      p.value("clientId"),
			GrantID:       p.value("grantId"),
			RequestID:     p.value("requestId"),
			InteractionID: p.value("interactionId"),
			From:          from, To: to, After: p.value("after"),
			Limit: p.limit,
		})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/authentication-events/{eventId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		if !eventID.MatchString(p.PathValue("eventId")) || p.PathValue("eventId") == "." || p.PathValue("eventId") == ".." {
			return nil, errInput
		}
		result, err := s.sdk.GetOrganizationAuthenticationEventWithResponse(ctx, p.org, p.PathValue("eventId"),
			&api.GetOrganizationAuthenticationEventParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
