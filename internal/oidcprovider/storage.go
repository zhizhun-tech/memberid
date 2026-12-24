package oidcprovider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/browserauth"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func (s *storage) CreateAuthRequest(ctx context.Context, input *oidc.AuthRequest, hintSubject string) (op.AuthRequest, error) {
	registered, err := s.client(ctx, input.ClientID)
	if err != nil {
		return nil, err
	}
	if input.IDTokenHint != "" {
		var hint oidc.IDTokenClaims
		if _, err := oidc.ParseToken(input.IDTokenHint, &hint); err != nil || hint.Subject != hintSubject || !validHint(&hint, input.ClientID) {
			return nil, oidc.ErrInvalidRequest()
		}
		if _, _, err := subjectKeys(registered.registration.SubjectKind, hintSubject); err != nil {
			return nil, oidc.ErrInvalidRequest()
		}
	}
	if !registered.permitsRedirect(input.RedirectURI) {
		return nil, oidc.ErrInvalidRequest()
	}
	if input.ResponseMode != "" && input.ResponseMode != oidc.ResponseModeQuery && input.ResponseMode != oidc.ResponseModeFragment {
		return nil, oidc.ErrInvalidRequest().WithDescription("Supported response modes are query and fragment")
	}
	challenge, err := base64.RawURLEncoding.DecodeString(input.CodeChallenge)
	if err != nil || len(challenge) != 32 || input.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return nil, oidc.ErrInvalidRequest().WithDescription("PKCE S256 is required")
	}
	if !slices.Contains(input.Scopes, "openid") {
		return nil, oidc.ErrInvalidScope()
	}
	for _, scope := range input.Scopes {
		if scope == "offline_access" && registered.registration.Refresh {
			continue
		}
		if !slices.Contains([]string{"openid", "profile", "email", "phone"}, scope) && !registered.IsScopeAllowed(scope) {
			return nil, oidc.ErrInvalidScope()
		}
	}
	for _, prompt := range input.Prompt {
		if !slices.Contains([]string{"none", "login", "consent", "select_account"}, prompt) {
			return nil, oidc.ErrInvalidRequest()
		}
	}
	browser, _ := ctx.Value(browserKey{}).(string)
	if browser == "" {
		return nil, oidc.ErrServerError()
	}
	issuer := s.service.configuration.Issuer
	audiences := requestedResources(ctx)
	scopes, prefixes, err := resolveAPINames(ctx, s.service.store.Database(), input.Scopes)
	if err != nil {
		return nil, err
	}
	if len(prefixes) > 0 && len(audiences) == 0 {
		for _, token := range scopes {
			if prefixes[token] == "" {
				continue
			}
			id, _ := apiScope(token)
			if !slices.Contains(audiences, "api://"+id) {
				audiences = append(audiences, "api://"+id)
			}
		}
	}
	explicit := len(audiences) != 0
	access, err := s.bindAPI(ctx, registered, scopes, audiences, prefixes)
	if err == nil && (len(access) > 0 || slices.Contains(audiences, issuer+identity.UserInfoPath)) {
		if original, ok := ctx.Value(originalScopesKey{}).([]string); ok && !slices.Equal(original, input.Scopes) {
			return nil, oidc.ErrInvalidScope()
		}
		input.Scopes = scopes
		audiences = slices.Clone(audiences)
	}
	if err != nil {
		return nil, err
	}
	if len(access) == 0 {
		if explicit {
			err = registered.validateResources(issuer, input.Scopes, audiences)
		} else {
			audiences, err = registered.accessAudiences(issuer, input.Scopes)
		}
	}
	if err != nil {
		return nil, err
	}
	request := &authorizationRequest{ID: newID(), ClientRevision: registered.loginRevision(input.RedirectURI), grant: grant{InteractionID: newID(), ClientID: input.ClientID, ClientName: registered.displayName, Scopes: grantScopes(input.Scopes), Audience: audiences}, Input: *input, HintSubject: hintSubject, Interaction: browserauth.Interaction{BrowserHash: config.SecretHash(browser), CSRF: config.RandomSecret()}}
	request.Input.IDTokenHint = "" // The OP already validated the hint and supplied its subject.
	request.UserInfoGroups = slices.Contains(input.Scopes, "groups")
	request.ExplicitResources = explicit
	request.APIAccess = access
	request.APIPrefixes = prefixes
	if id, ok := ctx.Value(delegationKey{}).(string); ok {
		d, err := identity.ActiveDelegation(ctx, s.service.store.Database(), id)
		if err != nil || d.ClientID != input.ClientID || d.OrganizationID != access[d.SourceID].OrganizationID ||
			!slices.Contains(input.Scopes, d.Source.ScopeToken(d.SourceScope)) {
			return nil, oidc.ErrInvalidTarget()
		}
		request.Delegation = &d
	}
	request.ProviderOrganizationID = registered.registration.OrganizationID
	if registered.registration.SubjectKind == "member" {
		if err := s.service.store.Database().QueryRow(ctx, `SELECT admission_revision,scope_loss_revision,nextval('authentication_order') FROM oidc_clients WHERE client_id=$1`,
			identity.ParseKey[identity.OIDCApplication](input.ClientID)).Scan(&request.AdmissionRevision, &request.ScopeLossRevision, &request.RequestOrder); err != nil {
			return nil, oidc.ErrServerError()
		}
	}
	if registered.localPolicy && request.ProviderOrganizationID != "" {
		request.EnablementID, err = registered.organizationActivation(ctx, s.service.store.Database(), request.ProviderOrganizationID)
		if errors.Is(err, identity.ErrIneligible) {
			return nil, oidc.ErrAccessDenied()
		}
		if err != nil {
			return nil, oidc.ErrServerError()
		}
	}
	if organizationID, present := ctx.Value(launchOrganizationKey{}).(string); present {
		if err := s.service.bindLaunchOrganization(ctx, request, organizationID); err != nil {
			if errors.Is(err, identity.ErrIneligible) || errors.Is(err, identity.ErrInvalid) || errors.Is(err, identity.ErrNotFound) {
				return nil, oidc.ErrInvalidRequest().WithDescription("Organization login is unavailable")
			}
			return nil, oidc.ErrServerError()
		}
	}
	request.entry = &oidcLoginEntry{Issuer: s.service.configuration.Issuer, ExpiresAt: s.service.now().Add(time.Duration(s.service.loginMinutes.Browser) * time.Minute), Request: *request}
	return request, s.service.sealLoginEntry(request)
}

func (s *storage) loadRequest(ctx context.Context, column string, value any) (*authorizationRequest, error) {
	var data []byte
	var revision int64
	var expiry time.Time
	if err := s.service.store.Database().QueryRow(ctx, "SELECT data,revision,expires_at FROM authentication_requests WHERE "+column+"=$1", value).Scan(&data, &revision, &expiry); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, oidc.ErrInvalidGrant().WithParent(err)
		}
		return nil, oidc.ErrServerError()
	}
	if !expiry.After(s.service.now()) {
		return nil, oidc.ErrInvalidGrant().WithParent(errRequestExpired)
	}
	result := &authorizationRequest{Interaction: browserauth.Interaction{Revision: revision}}
	if err := json.Unmarshal(data, result); err != nil {
		return nil, oidc.ErrServerError()
	}
	if result.Denied {
		return nil, oidc.ErrInvalidRequest()
	}
	return result, nil
}
func (s *storage) loginRequestByID(ctx context.Context, id string) (*authorizationRequest, error) {
	request, err := s.loadRequest(ctx, "id", identity.ParseRuntimeUUID(id))
	if err != nil {
		return nil, err
	}
	browser, _ := ctx.Value(browserKey{}).(string)
	if !sameSecret(request.BrowserHash, config.SecretHash(browser)) {
		return nil, oidc.ErrInvalidRequest()
	}
	return request, nil
}
func (s *storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	request, err := s.loginRequestByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if request.SAML != nil {
		return nil, oidc.ErrInvalidRequest()
	}
	return request, nil
}
func (s *storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	request, err := s.loadRequest(ctx, "code_hash", config.SecretHash(code))
	if err != nil {
		return nil, err
	}
	if request.SAML != nil {
		return nil, oidc.ErrInvalidGrant()
	}
	return request, nil
}
func (s *storage) SaveAuthCode(ctx context.Context, id, code string) error {
	use, _ := ctx.Value(browserUseKey{}).(*browserUse)
	err := pgx.BeginFunc(ctx, s.service.store.Database(), func(tx pgx.Tx) error {
		var data []byte
		if err := tx.QueryRow(ctx, "SELECT data FROM authentication_requests WHERE id=$1 AND protocol='oidc' AND code_hash IS NULL AND consumed_at IS NULL AND expires_at>$2 FOR UPDATE", identity.ParseRuntimeUUID(id), s.service.now()).Scan(&data); err != nil {
			return grantEligibilityError(err)
		}
		var request authorizationRequest
		if err := json.Unmarshal(data, &request); err != nil {
			return err
		}
		if !request.Complete {
			return oidc.ErrInvalidGrant()
		}
		registered, err := s.registeredClient(identity.LockOIDCClient(ctx, tx, request.ClientID))
		if err != nil {
			return err
		}
		if !request.permitsClient(registered) || !request.AbsoluteExpiry.IsZero() && !canIssue(s.service.now(), request.AbsoluteExpiry) {
			return oidc.ErrInvalidGrant()
		}
		if err := request.lockAPIs(ctx, tx); err != nil {
			return err
		}
		if err := s.service.renewBrowserSignIn(ctx, tx, &request, use); err != nil {
			return grantEligibilityError(err)
		}
		if err := s.lockMemberOrganization(ctx, tx, &request.grant); err != nil {
			return err
		}
		if err := s.eligible(ctx, tx, &request.grant); err != nil {
			return err
		}
		if err := s.approveConsent(ctx, tx, &request, registered); err != nil {
			return err
		}
		if _, err := request.effectiveGrant(ctx, tx, s.service.configuration.Issuer); err != nil {
			return err
		}
		data, err = json.Marshal(&request)
		if err != nil {
			return err
		}
		now := s.service.now()
		expires := now.Add(time.Duration(s.service.loginMinutes.AuthorizationCode) * time.Minute)
		result, err := tx.Exec(ctx, "UPDATE authentication_requests SET data=$5,code_hash=$2,expires_at=LEAST(expires_at,$3) WHERE id=$1 AND code_hash IS NULL AND consumed_at IS NULL AND expires_at>$4", identity.ParseRuntimeUUID(id), config.SecretHash(code), expires, now, data)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return oidc.ErrInvalidGrant()
		}
		return nil
	})
	if err == nil {
		use.commit(s.service)
	}
	return err
}
func (s *storage) DeleteAuthRequest(context.Context, string) error { return nil }

func (s *storage) saveRequest(ctx context.Context, request *authorizationRequest) error {
	if request.entry != nil {
		return s.insertLoginEntry(ctx, request)
	}
	return s.advanceRequest(ctx, s.service.store.Database(), request)
}

type requestWriter interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func (s *storage) advanceRequest(ctx context.Context, db requestWriter, request *authorizationRequest) error {
	var data []byte
	var token string
	var err error
	if request.browserHeldSAML() {
		token, err = s.service.sealSAMLLogin(request, request.Revision+1)
	} else {
		data, err = json.Marshal(request)
	}
	if err != nil {
		return err
	}
	result, err := db.Exec(ctx, "UPDATE authentication_requests SET data=COALESCE($2,data),revision=revision+1 WHERE id=$1 AND code_hash IS NULL AND consumed_at IS NULL AND expires_at>$3 AND revision=$4", identity.ParseRuntimeUUID(request.ID), data, s.service.now(), request.Revision)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return oidc.ErrInvalidRequest()
	}
	request.entryToken = token
	request.Revision++
	return nil
}

type databaseReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *storage) eligible(ctx context.Context, database databaseReader, g *grant) error {
	return s.checkEligibility(ctx, database, g, false)
}

func (s *storage) checkEligibility(ctx context.Context, database databaseReader, g *grant, projecting bool) error {
	if g.FactorID == "" || !g.AbsoluteExpiry.IsZero() && !g.AbsoluteExpiry.After(s.service.now()) {
		return oidc.ErrInvalidGrant()
	}
	registered, err := s.clientAt(ctx, database, g.ClientID)
	if err != nil {
		return err
	}
	if slices.Contains(g.Scopes, "groups") && !g.UserInfoGroups {
		return oidc.ErrInvalidGrant()
	}
	for _, scope := range g.Scopes {
		if scope == "offline_access" && registered.registration.Refresh {
			continue
		}
		if !slices.Contains([]string{"openid", "profile", "email", "phone"}, scope) && !registered.IsScopeAllowed(scope) {
			return oidc.ErrInvalidGrant()
		}
	}
	if len(g.APIAccess) > 0 {
		if !g.ExplicitResources || !registered.localPolicy {
			return oidc.ErrInvalidGrant()
		}
		if err := g.checkAPIs(ctx, database, projecting); err != nil {
			return err
		}
	} else if !registered.permitsAudiences(s.service.configuration.Issuer, g) {
		return oidc.ErrInvalidGrant()
	}
	var factorType, providerID string
	if err := database.QueryRow(ctx, "SELECT type,coalesce(provider_id::text,'') FROM authentication_factors WHERE id=$1 AND status='active'", identity.ParseKey[identity.Factor](g.FactorID)).Scan(&factorType, &providerID); err != nil {
		return grantEligibilityError(err)
	}
	if factorType != g.FactorType {
		return oidc.ErrInvalidGrant()
	}
	if g.MemberID == "" {
		if registered.registration.SubjectKind != "factor" || g.FactorType != "phone" || g.OrganizationID != "" || g.BindingID != "" {
			return oidc.ErrInvalidGrant()
		}
		return nil
	}
	if registered.registration.SubjectKind != "member" {
		return oidc.ErrInvalidGrant()
	}
	if err := registered.checkActivation(ctx, database, g.OrganizationID, g.EnablementID); err != nil {
		return grantEligibilityError(err)
	}
	if registered.localPolicy {
		if err := identity.CheckMemberAdmission(ctx, database, g.OrganizationID, g.ClientID, g.MemberID, g.AdmissionRevision); err != nil {
			return grantEligibilityError(err)
		}
		policy, err := identity.ApplicationAuthentication(ctx, database, false, g.OrganizationID, g.ClientID)
		if err != nil {
			return grantEligibilityError(err)
		}
		if !policy.Allows(factorType, providerID) {
			return oidc.ErrInvalidGrant()
		}
	}
	if err := identity.CheckMemberSignIn(ctx, database, g.MemberID, g.SessionID); err != nil {
		return grantEligibilityError(err)
	}
	binding, err := identity.MemberEvidence(ctx, database, g.FactorID, g.MemberID, g.OrganizationID)
	if err != nil {
		return grantEligibilityError(err)
	}
	if g.BindingID != "" && binding != g.BindingID {
		return oidc.ErrInvalidGrant()
	}
	g.BindingID = binding
	return nil
}

func (s *storage) CreateAccessToken(ctx context.Context, input op.TokenRequest) (string, time.Time, error) {
	if request, ok := input.(*applicationTokenRequest); ok {
		authenticated, _ := ctx.Value(authenticatedClientKey{}).(*authenticatedClient)
		if authenticated == nil || authenticated.id != request.ClientID {
			return "", time.Time{}, oidc.ErrInvalidClient()
		}
		id, expiry := newID(), s.service.now().Add(accessLifetime)
		if request.resource == s.service.configuration.Issuer+identity.SCIMResourcePath {
			err := s.service.store.IssueSCIMToken(ctx, request.ApplicationIdentity, authenticated.proof(), id, expiry, request.scopes)
			if errors.Is(err, identity.ErrIneligible) {
				return "", time.Time{}, oidc.ErrInvalidScope()
			}
			if err != nil {
				return "", time.Time{}, oidc.ErrServerError()
			}
			return id, expiry, nil
		}
		if err := s.service.store.IssueApplicationToken(ctx, request.ID, request.ClientID, authenticated.proof(), id, expiry); err != nil {
			return "", time.Time{}, oidc.ErrInvalidGrant()
		}
		return id, expiry, nil
	}
	request, ok := input.(*authorizationRequest)
	if !ok {
		return "", time.Time{}, oidc.ErrInvalidGrant()
	}
	access, _, expiry, err := s.createCodeTokens(ctx, request, false)
	return access, expiry, err
}
func (s *storage) createCodeTokens(ctx context.Context, request *authorizationRequest, withRefresh bool) (access string, refresh string, expiry time.Time, resultErr error) {
	var accessGrant grant
	event := grantEvent(ctx, &request.grant)
	event.Type, event.GrantID = "oidc.grant.issue", ""
	// The protocol library authenticates and matches this client before issuance.
	event.Actor = authevent.Actor{Kind: "client", ID: request.ClientID}
	replayed, revoked, commitReady := false, false, false
	var reuse authevent.Event
	var replayErr error
	defer func() {
		if replayed {
			s.recordReuse(reuse, revoked, replayErr, commitReady)
			return
		}
		if resultErr == nil {
			event.GrantID = accessGrant.ID
		}
		s.service.events.Offer(operationResult(event, resultErr, commitReady))
	}()
	if request.SAML != nil || !request.Complete {
		return "", "", time.Time{}, oidc.ErrInvalidGrant()
	}
	tokenID := newID()
	refreshSecret := ""
	if withRefresh {
		refreshSecret = config.RandomSecret()
	}
	observation, observationErr := s.observeDirectory(ctx, &request.grant)
	err := pgx.BeginFunc(ctx, s.service.store.Database(), func(tx pgx.Tx) error {
		registered, err := s.issuanceClient(ctx, tx, request.ClientID)
		if err != nil {
			return err
		}
		if withRefresh && !registered.authenticatedRenewal(ctx, &request.grant) {
			return oidc.ErrInvalidClient()
		}
		if !request.permitsClient(registered) || withRefresh != slices.Contains(request.Scopes, oidc.ScopeOfflineAccess) {
			return oidc.ErrInvalidGrant()
		}
		if err := request.lockAPIs(ctx, tx); err != nil {
			return err
		}
		var sessionID string
		var sessionExpiry time.Time
		if err := tx.QueryRow(ctx, `SELECT id,expires_at FROM authentication_sessions WHERE id=$1 AND revoked_at IS NULL AND expires_at>$2 AND absolute_expires_at>$2
 AND ($3::uuid IS NULL OR NOT $3=ANY(browser_signed_out_members)) FOR UPDATE`, identity.ParseRuntimeUUID(request.SessionID), s.service.now(), identity.OptionalKey[identity.Member](request.MemberID)).Scan(&sessionID, &sessionExpiry); err != nil {
			return grantEligibilityError(err)
		}
		now := s.service.now()
		if !sessionExpiry.After(now) {
			return oidc.ErrInvalidGrant()
		}
		grantID := newID()
		consumed, err := tx.Exec(ctx, `UPDATE authentication_requests SET consumed_at=$2,grant_id=$3
			WHERE id=$1 AND consumed_at IS NULL AND code_hash IS NOT NULL AND expires_at>$2`,
			identity.ParseRuntimeUUID(request.ID), now, identity.ParseRuntimeUUID(grantID))
		if err != nil {
			return err
		}
		if consumed.RowsAffected() != 1 {
			// Expiry or disappearance between lookup and consumption is not reuse.
			var consumedAt *time.Time
			var issuedID *string
			if err := tx.QueryRow(ctx, "SELECT consumed_at,grant_id FROM authentication_requests WHERE id=$1", identity.ParseRuntimeUUID(request.ID)).Scan(&consumedAt, &issuedID); err != nil {
				return grantEligibilityError(err)
			}
			if consumedAt == nil {
				return oidc.ErrInvalidGrant()
			}
			replayed = true
			reuse = grantEvent(ctx, &request.grant)
			reuse.EventID, reuse.Type, reuse.Outcome = authevent.NewID(), "oidc.authorizationCode.reuse", "detected"
			reuse.Actor, reuse.OccurredAt = event.Actor, s.service.now().UTC()
			// Grant cleanup can leave a consumed code with no target.
			if issuedID == nil {
				reuse.GrantID = ""
				return nil
			}
			reuse.GrantID = *issuedID
			changed, err := tx.Exec(ctx, `UPDATE oidc_grants SET revoked_at=$2
				WHERE id=$1 AND revoked_at IS NULL AND client_id=$3 AND session_id=$4`,
				identity.ParseRuntimeUUID(*issuedID), now, identity.ParseKey[identity.OIDCApplication](request.ClientID), identity.ParseRuntimeUUID(sessionID))
			revoked, commitReady = changed.RowsAffected() == 1, err == nil
			return err
		}
		if err := s.validateDirectory(ctx, tx, observation, observationErr); err != nil {
			return err
		}
		if err := s.lockMemberOrganization(ctx, tx, &request.grant); err != nil {
			return err
		}
		// Lock the Member after its organization, then check eligibility in
		// a fresh snapshot. A concurrent block must see and revoke any grant
		// we issue first. Renewal already locks the grant itself.
		if request.MemberID != "" {
			var memberID string
			if err := tx.QueryRow(ctx, "SELECT id FROM members WHERE id=$1 AND sign_in_floor<=$2 FOR SHARE", identity.ParseKey[identity.Member](request.MemberID), request.RequestOrder).Scan(&memberID); err != nil {
				return grantEligibilityError(err)
			}
		}
		if err := s.checkEligibility(ctx, tx, &request.grant, true); err != nil {
			return err
		}
		if uri := registered.registration.BackchannelLogoutURI; uri != "" {
			// The session lock serializes issuance with confirmed logout. Keep
			// the RP binding even when its grant expires or is revoked separately.
			err := tx.QueryRow(ctx, `INSERT INTO oidc_logout_sessions(session_id,client_id,subject,destination_hash)
				VALUES($1,$2,$3,$4) ON CONFLICT (session_id,client_id,subject,destination_hash)
				DO UPDATE SET subject=EXCLUDED.subject RETURNING sid`,
				identity.ParseRuntimeUUID(sessionID), identity.ParseKey[identity.OIDCApplication](request.ClientID), request.GetSubject(), config.SecretHash(uri)).Scan(&request.RPSessionID)
			if err != nil {
				return err
			}
		}
		issued := request.grant
		issued.ID = grantID
		// A missing maximum is omitted in JSON and stored as PostgreSQL infinity.
		var absolute *time.Time
		if !issued.AbsoluteExpiry.IsZero() {
			issued.AbsoluteExpiry = issued.AbsoluteExpiry.Truncate(time.Microsecond)
			absolute = &issued.AbsoluteExpiry
		}
		now = s.service.now().Truncate(time.Microsecond)
		if !canIssue(now, issued.cap(sessionExpiry)) {
			return oidc.ErrInvalidGrant()
		}
		deadline := issued.cap(now.Add(refreshLifetime))
		if !withRefresh {
			deadline = issued.cap(minimum(sessionExpiry, now.Add(idTokenLifetime)))
		}
		data, err := json.Marshal(&issued)
		if err != nil {
			return err
		}
		var delegationID string
		if issued.Delegation != nil {
			delegationID = issued.Delegation.ID
		}
		grantKey := identity.ParseRuntimeUUID(issued.ID)
		if _, err := tx.Exec(ctx, `INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at,delegation_id)
            VALUES($1,$2,$3,$4,$5,coalesce($6,'infinity'::timestamptz),$7)`, grantKey, identity.ParseKey[identity.OIDCApplication](issued.ClientID), identity.ParseRuntimeUUID(issued.SessionID),
			data, deadline, absolute, identity.OptionalKey[identity.APIDelegation](delegationID)); err != nil {
			return err
		}
		// Bind the whole grant before narrowing a token to its requested audience.
		if len(issued.APIAccess) > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO oidc_grant_api_resources(grant_id,resource_id)
                SELECT $1, unnest($2::uuid[])`, grantKey, issued.apiResourceIDs()); err != nil {
				return err
			}
		}
		var requested []string
		if request.ExplicitResources && (len(request.APIAccess) > 0 || slices.Contains(request.Audience, s.service.configuration.Issuer+identity.UserInfoPath)) {
			requested, _ = ctx.Value(originalScopesKey{}).([]string)
		}
		effective, err := issued.effectiveGrant(ctx, tx, s.service.configuration.Issuer)
		if err != nil {
			return err
		}
		accessGrant, err = registered.accessForResource(s.service.configuration.Issuer, effective, requestedResources(ctx), requested)
		if err != nil {
			return err
		}
		expiry = accessGrant.prepareTokens(now, deadline, registered)
		if !canIssue(s.service.now(), expiry) {
			return oidc.ErrInvalidGrant()
		}
		if !withRefresh {
			// With no RT, retain only the authorization needed by the issued AT.
			if _, err := tx.Exec(ctx, "UPDATE oidc_grants SET expires_at=$2 WHERE id=$1", grantKey, expiry); err != nil {
				return err
			}
		}
		err = s.persistTokens(ctx, tx, &accessGrant, tokenID, expiry, refreshCredential{refreshSecret, data, now, deadline})
		commitReady = err == nil
		return err
	})
	replayErr = err
	if err != nil {
		return "", "", time.Time{}, err
	}
	if replayed {
		return "", "", time.Time{}, oidc.ErrInvalidGrant()
	}
	request.grant = accessGrant
	return tokenID, refreshSecret, expiry, nil
}

func (s *storage) accessGrant(ctx context.Context, id, subject string) (*grant, error) {
	result := new(grant)
	_, err := scanTokenGrant(s.service.store.Database().QueryRow(ctx, accessTokenGrant+`
        AND t.expires_at>$2 AND g.expires_at>$2 AND g.absolute_expires_at>$2 AND g.revoked_at IS NULL
        AND s.revoked_at IS NULL AND s.absolute_expires_at>$2`, identity.ParseRuntimeUUID(id), s.service.now()), result)
	if err == nil && result.GetSubject() != subject {
		return nil, &oidc.Error{ErrorType: "invalid_token"}
	}
	if err == nil {
		err = s.eligible(ctx, s.service.store.Database(), result)
	}
	if err == nil {
		err = result.checkIssuedScopes(ctx, s.service.store.Database())
	}
	if err != nil {
		if errors.Is(grantEligibilityError(err), oidc.ErrInvalidGrant()) || errors.Is(err, oidc.ErrInvalidClient()) {
			return nil, &oidc.Error{ErrorType: "invalid_token"}
		}
		return nil, oidc.ErrServerError()
	}
	return result, nil
}
func (s *storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, errors.New("request-bound claims required")
}
func (s *storage) GetPrivateClaimsFromRequest(ctx context.Context, input op.TokenRequest, _ []string) (map[string]any, error) {
	if request, ok := input.(*applicationTokenRequest); ok {
		return map[string]any{"scope": strings.Join(request.scopes, " "), "tokenUse": "access", "org_id": request.OrganizationID}, nil
	}
	g, err := requestGrant(input)
	if err != nil {
		return nil, err
	}
	claims := map[string]any{"scope": strings.Join(g.Scopes, " "), "tokenUse": "access", "auth_time": g.AuthTime.Unix(), "amr": g.GetAMR()}
	if len(g.APIAccess) > 0 {
		return map[string]any{"scope": strings.Join(g.Scopes, " "), "tokenUse": "access", "org_id": g.OrganizationID}, nil
	}
	registered, err := s.client(ctx, g.ClientID)
	if err != nil {
		return nil, err
	}
	if g.MemberID != "" {
		claims["org_id"] = g.OrganizationID
	}
	if registered.registration.EvidenceScope != "" && slices.Contains(g.Scopes, registered.registration.EvidenceScope) {
		evidence := map[string]any{"factorId": g.FactorID, "factorType": g.FactorType, "method": g.Method, "authenticatedAt": g.AuthTime.Unix(), "expiresAt": g.cap(g.issuedAt.Add(accessLifetime)).Unix()}
		claims["authentication"] = evidence
		if g.MemberID != "" {
			claims["memberId"] = g.MemberID
			claims["bindingId"] = g.BindingID
		}
	}
	return claims, nil
}
func (s *storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}
func (s *storage) SetUserinfoFromRequest(ctx context.Context, info *oidc.UserInfo, input op.IDTokenRequest, scopes []string) error {
	g, err := requestGrant(input)
	if err != nil {
		return err
	}
	if g.MemberID != "" {
		info.AppendClaims("org_id", g.OrganizationID)
	}
	sid := g.RPSessionID
	if sid == "" {
		sid = g.SessionID
	}
	info.AppendClaims("sid", sid)
	return s.userinfo(ctx, info, g, scopes)
}
func (s *storage) userinfo(ctx context.Context, info *oidc.UserInfo, g *grant, scopes []string) error {
	info.Subject = g.GetSubject()
	if g.MemberID != "" && slices.Contains(scopes, "profile") {
		member, err := s.service.store.Member(ctx, identity.ParseKey[identity.Organization](g.OrganizationID), identity.ParseKey[identity.Member](g.MemberID))
		if err != nil {
			return err
		}
		info.Name = member.DisplayName
		info.PreferredUsername = g.MemberID
	}
	if g.FactorType == "phone" && slices.Contains(scopes, "phone") {
		factor, err := s.service.store.Factor(ctx, identity.ParseKey[identity.Factor](g.FactorID))
		if err != nil {
			return err
		}
		info.PhoneNumber = factor.Subject
		info.PhoneNumberVerified = true
	}
	return nil
}
func (s *storage) SetUserinfoFromToken(ctx context.Context, info *oidc.UserInfo, id, subject, _ string) error {
	g, err := s.accessGrant(ctx, id, subject)
	if err != nil {
		return err
	}
	if g.ExplicitResources && !slices.Contains(g.Audience, s.service.configuration.Issuer+"/oauth/userinfo") {
		return &oidc.Error{ErrorType: "invalid_token"}
	}
	userinfo := s.service.configuration.Issuer + identity.UserInfoPath
	if g.MemberID != "" && g.Consent != nil && g.Consent.Recipients[identity.ManagedEmailConsent] == userinfo &&
		slices.Contains(g.Scopes, "email") && slices.Contains(g.Audience, userinfo) {
		address, err := s.service.store.UserInfoEmail(ctx, g.OrganizationID, g.ClientID, g.MemberID, userinfo, g.Consent.Since, g.Consent.Offline)
		if err != nil {
			return oidc.ErrServerError()
		}
		if address != "" {
			info.Email = address
			// The library omits a false EmailVerified field by default.
			info.AppendClaims("email_verified", false)
		}
	}
	if g.MemberID != "" && g.UserInfoGroups && slices.Contains(g.Scopes, "groups") && slices.Contains(g.Audience, s.service.configuration.Issuer+identity.UserInfoPath) {
		ids, err := s.service.store.VisibleGroupIDs(ctx, g.OrganizationID, g.ClientID, g.MemberID)
		if err != nil {
			if writer, ok := ctx.Value(userinfoStatusKey{}).(*userinfoWriter); ok {
				writer.unavailable = true
			}
			return oidc.ErrServerError()
		}
		info.AppendClaims("groups", ids)
	}
	return s.userinfo(ctx, info, g, g.Scopes)
}

type tokenSource uint8

const (
	unknownToken tokenSource = iota
	applicationToken
	scimToken
	grantAccessToken
	grantRefreshToken
)

// Token IDs are independently allocated. Resolve the issuer's record before
// validating its subject. Reject a collision rather than choosing a namespace.
func (s *storage) tokenSource(ctx context.Context, id string) (tokenSource, error) {
	if !validTokenID(id) {
		return unknownToken, nil
	}
	var application, scim, access, refresh bool
	err := s.service.store.Database().QueryRow(ctx, `SELECT
        EXISTS (SELECT 1 FROM management_application_tokens WHERE id=$1),
        EXISTS (SELECT 1 FROM management_application_tokens WHERE id=$1 AND scim_scopes IS NOT NULL),
        EXISTS (SELECT 1 FROM oidc_access_tokens WHERE id=$1),
        EXISTS (SELECT 1 FROM oidc_refresh_tokens WHERE id=$1)`, identity.ParseRuntimeUUID(id)).Scan(&application, &scim, &access, &refresh)
	switch {
	case err != nil:
		return unknownToken, err
	case application && (access || refresh) || access && refresh:
		return unknownToken, nil
	case scim:
		return scimToken, nil
	case application:
		return applicationToken, nil
	case access:
		return grantAccessToken, nil
	case refresh:
		return grantRefreshToken, nil
	default:
		return unknownToken, nil
	}
}

func (s *storage) SetIntrospectionFromToken(ctx context.Context, info *oidc.IntrospectionResponse, id, subject, clientID string) error {
	source, err := s.tokenSource(ctx, id)
	if err != nil {
		return oidc.ErrServerError()
	}
	if source == scimToken {
		access, err := identity.SCIMTokenAccess(ctx, s.service.store.Database(), subject, id, clientID)
		if errors.Is(err, identity.ErrInvalidSCIMToken) {
			return oidc.ErrInvalidGrant()
		}
		if err != nil {
			return oidc.ErrServerError()
		}
		info.Active = true
		info.Subject, info.ClientID, info.Issuer = subject, clientID, s.service.configuration.Issuer
		info.Audience = []string{info.Issuer + identity.SCIMResourcePath}
		info.Expiration = oidc.FromTime(access.ExpiresAt)
		info.Scope = access.Scopes
		info.Claims = map[string]any{"org_id": access.OrganizationID}
		return nil
	}
	if source == applicationToken {
		if _, _, err := s.service.store.VerifyApplicationToken(ctx, subject, id, clientID); err != nil {
			if errors.Is(err, identity.ErrManagementSession) {
				return oidc.ErrInvalidGrant()
			}
			return oidc.ErrServerError()
		}
		info.Active = true
		info.Subject = subject
		info.ClientID = clientID
		info.Audience = []string{s.service.configuration.Issuer + identity.ManagementResourcePath}
		info.Scope = []string{identity.ManagementScope}
		return nil
	}
	if source != grantAccessToken {
		return oidc.ErrInvalidGrant()
	}
	g, err := s.accessGrant(ctx, id, subject)
	if err != nil {
		return err
	}
	if g.ClientID != clientID || g.Delegated {
		return oidc.ErrInvalidClient()
	}
	info.Active = true
	info.Subject = subject
	info.ClientID = g.ClientID
	info.Audience, _ = g.apiClaims()
	info.Scope = g.responseScopes()
	return nil
}

func (s *storage) RevokeToken(ctx context.Context, id, subject, clientID string) *oidc.Error {
	// The protocol adapter also calls this for unrecognized input. A bare identifier
	// is not a verified token and must never reach the revocation mutation.
	if subject == "" || !utf8.ValidString(subject) || strings.ContainsRune(subject, 0) {
		return nil
	}
	source, err := s.tokenSource(ctx, id)
	if err != nil {
		return oidc.ErrServerError()
	}
	if source == applicationToken || source == scimToken {
		application := identity.ParseKey[identity.ApplicationIdentity](subject)
		if !application.Valid() {
			return nil
		}
		_, err := s.service.store.Database().Exec(ctx, "DELETE FROM management_application_tokens t USING management_application_identities i WHERE t.id=$1 AND t.identity_id=i.id AND i.id=$2 AND i.client_id=$3", id, application, identity.ParseKey[identity.OIDCApplication](clientID))
		if err != nil {
			return oidc.ErrServerError()
		}
		return nil
	}
	if source == unknownToken {
		return nil
	}
	registered, err := s.client(ctx, clientID)
	if err != nil {
		return oidc.ErrServerError()
	}
	member, factor, err := subjectKeys(registered.registration.SubjectKind, subject)
	if err != nil {
		return nil
	}
	event := authevent.Event{Type: "grant.revoke", Trigger: "clientRevocation", ClientID: clientID, RequestID: authevent.FromContext(ctx).RequestID, Actor: authevent.Actor{Kind: "client", ID: clientID}}
	var grantID string
	var data []byte
	// A delegated access token belongs to the exchange client. Its original
	// client may revoke the source grant only with its own credential.
	lookup := "SELECT grant_id FROM oidc_access_tokens WHERE id=$2 AND data->>'delegated' IS DISTINCT FROM 'true'"
	if source == grantRefreshToken {
		lookup = "SELECT grant_id FROM oidc_refresh_tokens WHERE id=$2"
	}
	err = s.service.store.Database().QueryRow(ctx, `UPDATE oidc_grants SET revoked_at=$3
        WHERE revoked_at IS NULL AND client_id=$1
          AND (member_id=$4 OR (member_id IS NULL AND authentication_factor_id=$5))
          AND id=(`+lookup+`)
        RETURNING id,data`, identity.ParseKey[identity.OIDCApplication](clientID), identity.ParseRuntimeUUID(id), s.service.now(), member, factor).Scan(&grantID, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err == nil {
		event = revokedGrantEvent(ctx, grantID, data, event.Actor, "clientRevocation")
	}
	// Autocommit acknowledgement may be lost; do not claim rollback on transport errors.
	s.service.events.Offer(operationResult(event, err, true))
	if err != nil {
		return oidc.ErrServerError()
	}
	return nil
}
func (s *storage) TerminateSession(context.Context, string, string) error {
	return oidc.ErrInvalidRequest().WithDescription("Use the browser logout endpoint")
}
func (s *storage) endSession(ctx context.Context, sessionID, sessionHash string) error {
	return s.endBrowserSessions(ctx, []browserSignIn{{id: sessionID, hash: sessionHash}}, "")
}

// Lock the reviewed sessions in a consistent order. Issuance and browser
// sign-out serialize on these rows, including a grant issued after review.
func (s *storage) endBrowserSessions(ctx context.Context, sessions []browserSignIn, member string) error {
	type result struct {
		event   authevent.Event
		effects sessionGrantEffects
	}
	var results []result
	slices.SortFunc(sessions, func(a, b browserSignIn) int { return strings.Compare(a.id, b.id) })
	now := s.service.now()
	ready := false
	err := pgx.BeginFunc(ctx, s.service.store.Database(), func(tx pgx.Tx) error {
		for _, session := range sessions {
			id := identity.ParseRuntimeUUID(session.id)
			var expected string
			var data []byte
			var active bool
			err := tx.QueryRow(ctx, `SELECT secret_hash,verification,revoked_at IS NULL AND least(expires_at,absolute_expires_at)>$2
 AND ($3::uuid IS NULL OR NOT $3=ANY(browser_signed_out_members)) FROM authentication_sessions WHERE id=$1 FOR UPDATE`, id, now, identity.OptionalKey[identity.Member](member)).Scan(&expected, &data, &active)
			if errors.Is(err, pgx.ErrNoRows) || err == nil && !active {
				if member != "" || len(sessions) > 1 {
					return identity.ErrIneligible
				}
				continue
			}
			if err != nil {
				return err
			}
			if !sameSecret(expected, session.hash) {
				return oidc.ErrInvalidRequest()
			}
			event := authevent.Event{EventID: authevent.NewID(), Type: "session.revoke", Trigger: "browserLogout", RequestID: authevent.FromContext(ctx).RequestID, SessionID: session.id, MemberID: member}
			var verified identity.Verification
			if json.Unmarshal(data, &verified) == nil && verified.Factor.ID != "" {
				event.FactorID, event.Method = verified.Factor.ID, verified.Method
				event.Actor = authevent.Actor{Kind: "factor", ID: verified.Factor.ID}
			}
			results = append(results, result{event: event})
			reason := browserSignOut
			if member != "" {
				reason = memberBrowserSignOut
				_, err = tx.Exec(ctx, "UPDATE authentication_sessions SET browser_signed_out_members=array_append(browser_signed_out_members,$2) WHERE id=$1", id, identity.ParseKey[identity.Member](member))
			} else {
				_, err = tx.Exec(ctx, "UPDATE authentication_sessions SET expires_at=$2 WHERE id=$1", id, now)
			}
			if err != nil {
				return err
			}
			if err := results[len(results)-1].effects.revoke(ctx, tx, session.id, now, event, reason); err != nil {
				return err
			}
		}
		ready = true
		return nil
	})
	for _, res := range results {
		res.event.OccurredAt = s.service.now().UTC()
		s.service.events.Offer(operationResult(res.event, err, ready))
		if err == nil {
			res.effects.record(s.service.events, res.event.OccurredAt)
		}
	}
	return err
}

// Member eligibility changes and token issuance take complementary organization locks.
func (s *storage) lockMemberOrganization(ctx context.Context, tx pgx.Tx, g *grant) error {
	if g.MemberID == "" {
		return nil
	}
	var id string
	if err := tx.QueryRow(ctx, "SELECT id FROM organizations WHERE id=$1 FOR SHARE", identity.ParseKey[identity.Organization](g.OrganizationID)).Scan(&id); err != nil {
		return grantEligibilityError(err)
	}
	return nil
}
