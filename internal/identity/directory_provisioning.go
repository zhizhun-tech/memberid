package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

type directoryProvider interface {
	SearchEmployees(context.Context, string, string, string, string, int, func(int, dingtalk.DirectoryEmployee) bool) error
	DingTalkDirectoryProvider
}

type DirectoryCandidate struct {
	Selection   string `json:"selection"`
	DisplayName string `json:"displayName"`
	EmployeeID  string `json:"employeeId"`
	Department  string `json:"department,omitempty"`
	Title       string `json:"title,omitempty"`
	JobNumber   string `json:"jobNumber,omitempty"`
}
type DirectorySearch struct {
	Items      []DirectoryCandidate `json:"items"`
	NextOffset *int                 `json:"nextOffset,omitempty"`
}
type directorySelection struct {
	User, Union    string
	Expires        time.Time
	SearchRevision int64
	Order          int64
}

func (s *ManagementService) authorizeDirectory(ctx context.Context, db queryer, p Principal, org string) error {
	if !ValidID(org, OrganizationKind) {
		return ErrInvalid
	}
	if org == s.store.systemOrganizationID {
		return ErrForbidden
	}
	if p.kind == directoryApplicationPrincipal {
		authority, err := applicationTokenAuthority(ctx, db, p)
		if err != nil {
			return err
		}
		if org != authority.OrganizationID {
			return ErrForbidden
		}
		if !authority.DirectoryProvisioning {
			var anyGrant bool
			// A token can outlive an unrelated provider edit for its directory
			// generation. It cannot inherit the edited provider assignment.
			if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT FROM application_directory_grants g
			 JOIN management_application_identities i ON i.id=g.identity_id
			 JOIN management_application_tokens t ON t.id=$2 AND t.identity_id=i.id AND t.scim_scopes IS NULL AND t.identity_revision=i.revision
			 WHERE g.identity_id=$1)`, p.applicationID, p.tokenID).Scan(&anyGrant); err != nil {
				return err
			}
			if !anyGrant {
				return ErrForbidden
			}
		}
		return nil
	}
	if !p.management() {
		return ErrForbidden
	}
	return authorizeAll(ctx, db, p, membersResource.require(actionCreate, org), providersResource.require(actionList, org))
}

type DirectorySource struct {
	Type         string `json:"type"`
	CanProvision bool   `json:"canProvision"`
	ID           string `json:"id"`
	DisplayName  string `json:"displayName"`
	ClientID     string `json:"clientId"`
}

func (s *ManagementService) DirectorySources(ctx context.Context, p Principal, org, kind string) ([]DirectorySource, error) {
	if err := s.authorizeDirectory(ctx, s.store.pool, p, org); err != nil {
		return nil, err
	}
	rows, err := s.store.pool.Query(ctx, `WITH sources AS (
 SELECT provider_id,organization_id,display_name,client_id,'dingtalk' AS kind FROM dingtalk_applications WHERE enabled AND authorization_status='active'
 UNION ALL
 SELECT provider_id,organization_id,display_name,client_id,'feishu' FROM feishu_applications WHERE enabled AND authorization_status='active')
 SELECT a.kind,($3 OR g.access='provision'),a.provider_id,a.display_name,a.client_id FROM sources a JOIN organizations o ON o.id=a.organization_id
 LEFT JOIN application_directory_grants g ON g.provider_id=a.provider_id AND g.identity_id=$4
 WHERE o.id=$1 AND o.status='enabled' AND ($2='' OR a.kind=$2) AND ($3 OR g.access IS NOT NULL)
 ORDER BY a.display_name,a.provider_id`, keyOf[Organization](org), kind, p.management(), OptionalKey[ApplicationIdentity](p.applicationID.String()))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[DirectorySource])
}

func (s *ManagementService) directorySource(ctx context.Context, p Principal, org, source string) (DingTalkCredentials, directoryProvider, error) {
	if err := s.authorizeDirectory(ctx, s.store.pool, p, org); err != nil {
		return DingTalkCredentials{}, nil, err
	}
	if s.dingTalk == nil {
		return DingTalkCredentials{}, nil, ErrProviderUnavailable
	}
	provider, ok := s.dingTalk.checker.(directoryProvider)
	if !ok {
		return DingTalkCredentials{}, nil, ErrProviderUnavailable
	}
	o, err := s.store.Organization(ctx, ParseKey[Organization](org))
	if err != nil {
		return DingTalkCredentials{}, nil, err
	}
	if source == "" {
		sources, err := s.DirectorySources(ctx, p, org, "dingtalk")
		if err != nil {
			return DingTalkCredentials{}, nil, err
		}
		if len(sources) != 1 {
			return DingTalkCredentials{}, nil, ErrConflict
		}
		source = sources[0].ID
	}
	if err := s.authorizeSource(ctx, s.store.pool, p, org, source, false); err != nil {
		return DingTalkCredentials{}, nil, err
	}
	app, err := s.dingTalk.loadSource(ctx, org, source)
	if err != nil {
		return DingTalkCredentials{}, nil, err
	}
	if o.Status != "enabled" || !app.Enabled || app.AuthorizationStatus != "active" {
		return DingTalkCredentials{}, nil, ErrIneligible
	}
	app.organizationRevision = o.lifecycleRevision
	return app, provider, nil
}

func selectionAAD(app DingTalkApplication) ([]byte, error) {
	return directorySelectionAAD(ParseKey[Organization](app.OrganizationID), ParseKey[Provider](app.ProviderID),
		app.Revision, app.organizationRevision, app.lastRevocationRevision)
}

func directorySelectionAAD(org OrganizationID, provider ProviderID, revision, organizationRevision, lastRevocationRevision int64) ([]byte, error) {
	if !org.Valid() || !provider.Valid() {
		return nil, ErrProviderConfiguration
	}
	return json.Marshal([]any{"MemberID DingTalk directory selection v3", org.canonicalUUID(), provider.canonicalUUID(), revision, organizationRevision, lastRevocationRevision})
}

func (s *ManagementService) SearchDingTalkEmployees(ctx context.Context, p Principal, org, source, query string, offset int) (DirectorySearch, error) {
	var result DirectorySearch
	if !validText(query, 128) || offset < 0 || offset > 10000 {
		return result, ErrInvalid
	}
	app, provider, err := s.directorySource(ctx, p, org, source)
	if err != nil {
		return result, err
	}
	// Take the revision and the start of the five-minute lifetime on the database
	// clock before provider I/O, so a departure during search cannot be skipped.
	var pick directorySelection
	if err := s.store.pool.QueryRow(ctx, `SELECT directory_revision,nextval('authentication_order'),clock_timestamp()+interval '5 minutes'
 FROM dingtalk_applications WHERE provider_id=$1 FOR SHARE`, app.ProviderID).Scan(&pick.SearchRevision, &pick.Order, &pick.Expires); err != nil {
		return result, storageError(err)
	}
	timeout, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	query = strings.TrimSpace(query)
	aad, err := selectionAAD(app.DingTalkApplication)
	if err != nil {
		return result, err
	}
	key := reviewHash("DingTalk directory page", aad, pick.SearchRevision, p.memberID.String(), p.applicationID.String(), query)
	employees, resume, err := s.dingTalk.pages.search(timeout, provider, app, key, query, offset)
	if err != nil {
		return result, s.directoryFailure(ctx, app.DingTalkApplication, err)
	}
	current, _, err := s.directorySource(ctx, p, org, app.ProviderID)
	if err != nil {
		return result, err
	}
	nowAAD, err := selectionAAD(current.DingTalkApplication)
	if err != nil {
		return result, err
	}
	if string(aad) != string(nowAAD) {
		return result, ErrConflict
	}
	result.Items = make([]DirectoryCandidate, 0, len(employees))
	for _, e := range employees {
		pick.User, pick.Union = e.UserID, e.UnionID
		data, _ := json.Marshal(pick)
		selection := base64.RawURLEncoding.EncodeToString(s.dingTalk.cipher.Seal(nil, nil, data, aad))
		result.Items = append(result.Items, DirectoryCandidate{Selection: selection, DisplayName: e.Name, EmployeeID: e.UserID, Title: e.Title, JobNumber: e.JobNumber, Department: e.Department})
	}
	if resume > 0 && offset+dingtalk.DirectoryPageSize <= 10000 {
		next := offset + dingtalk.DirectoryPageSize
		result.NextOffset = &next
		s.dingTalk.pages.remember(key, next, resume)
	}
	return result, nil
}

func (s *ManagementService) directoryFailure(ctx context.Context, app DingTalkApplication, err error) error {
	if errors.Is(err, dingtalk.ErrAuthorizationDenied) {
		if _, recordErr := s.dingTalk.recordAuthorization(ctx, app, app.organizationRevision, "revoked"); recordErr != nil {
			return recordErr
		}
		if failure, ok := errors.AsType[*dingtalk.DirectoryError](err); ok && failure.Operation == dingtalk.ApplicationToken {
			return failure
		}
		return &dingtalk.DirectoryError{Operation: dingtalk.ApplicationToken, Cause: dingtalk.ErrAuthorizationDenied}
	}
	if errors.Is(err, dingtalk.ErrNotMember) || errors.Is(err, dingtalk.ErrIdentityConflict) {
		return ErrConflict
	}
	if failure, ok := errors.AsType[*dingtalk.DirectoryError](err); ok {
		return failure
	}
	return ErrProviderUnavailable
}

var errEmployeeChanged = errors.New("employee changed during directory verification")

type employeeAction struct {
	preview *DirectoryPreview
	review  *batchDecision
	bind    *directoryBinding
}

type provisioningCheck struct {
	bind   *directoryBinding
	review *batchDecision
	directorySelection
	verificationID string
}

// Register before provider I/O. Concurrent confirmations share the same ID until
// an event for this employee rotates it. No transaction spans a provider call.
func (c *provisioningCheck) begin(ctx context.Context, db queryer, app DingTalkApplication) error {
	err := db.QueryRow(ctx, `WITH source AS (
 SELECT provider_id FROM dingtalk_applications WHERE provider_id=$1 AND enabled AND authorization_status='active'
 AND revision=$2 AND last_revocation_revision=$3 AND clock_timestamp()<$4 FOR SHARE
 )
 INSERT INTO dingtalk_provisioning_guards(provider_id,external_member_id,expires_at)
 SELECT provider_id,$5,clock_timestamp()+interval '30 seconds' FROM source
 ON CONFLICT (provider_id,external_member_id) DO UPDATE
 SET expires_at=greatest(dingtalk_provisioning_guards.expires_at,excluded.expires_at)
 WHERE dingtalk_provisioning_guards.departure_revision<=$6
 RETURNING verification_id::text`, app.ProviderID, app.Revision, app.lastRevocationRevision, c.Expires, c.User, c.SearchRevision).Scan(&c.verificationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	return err
}

// The caller holds the same organization and source locks as event delivery.
func (c *provisioningCheck) validate(ctx context.Context, tx pgx.Tx, providerID string) error {
	var unchanged bool
	err := tx.QueryRow(ctx, `SELECT verification_id=$3 FROM dingtalk_provisioning_guards
 WHERE provider_id=$1 AND external_member_id=$2 AND departure_revision<=$4
 AND expires_at>clock_timestamp() AND clock_timestamp()<$5 FOR UPDATE`, providerID, c.User, c.verificationID, c.SearchRevision, c.Expires).Scan(&unchanged)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if !unchanged {
		return errEmployeeChanged
	}
	return nil
}

type DirectoryProvisioningResult struct {
	Waiting       string `json:"waiting,omitempty"`
	MemberID      string `json:"memberId"`
	Created       bool   `json:"created"`
	UsernameIssue string `json:"usernameIssue,omitempty"`
}

func (s *ManagementService) ProvisionDingTalkEmployee(ctx context.Context, p Principal, org, source, selection string) (DirectoryProvisioningResult, error) {
	// Only an observed change to this employee warrants a fresh read. The first
	// transaction has rolled back before rechecking the caller and selection.
	for range 2 {
		result, err := s.provisionSelectedEmployee(ctx, p, org, source, selection, employeeAction{})
		if !errors.Is(err, errEmployeeChanged) {
			return result, err
		}
	}
	return DirectoryProvisioningResult{}, ErrConflict
}

type DirectoryPreview struct {
	memberID, proposed string
	Waiting            string `json:"waiting,omitempty"`
	UsernamePreview
	Reuse bool `json:"reuse,omitempty"`
}

func (s *ManagementService) PreviewDingTalkEmployee(ctx context.Context, p Principal, org, source, selection string) (DirectoryPreview, error) {
	var preview DirectoryPreview
	if !p.management() {
		return preview, ErrForbidden
	}
	_, err := s.provisionSelectedEmployee(ctx, p, org, source, selection, employeeAction{preview: &preview})
	return preview, err
}

func (s *ManagementService) provisionSelectedEmployee(ctx context.Context, p Principal, org, source, selection string, action employeeAction) (DirectoryProvisioningResult, error) {
	preview, review := action.preview, action.review
	app, provider, err := s.directorySource(ctx, p, org, source)
	if err != nil {
		return DirectoryProvisioningResult{}, err
	}
	if err := s.authorizeSource(ctx, s.store.pool, p, org, app.ProviderID, true); err != nil {
		return DirectoryProvisioningResult{}, err
	}
	if len(selection) > 4096 {
		return DirectoryProvisioningResult{}, ErrInvalid
	}
	blob, err := base64.RawURLEncoding.DecodeString(selection)
	if err != nil || len(blob) < s.dingTalk.cipher.Overhead() {
		return DirectoryProvisioningResult{}, ErrInvalid
	}
	aad, err := selectionAAD(app.DingTalkApplication)
	if err != nil {
		return DirectoryProvisioningResult{}, err
	}
	data, err := s.dingTalk.cipher.Open(nil, nil, blob, aad)
	check := provisioningCheck{review: review, bind: action.bind}
	if err != nil || json.Unmarshal(data, &check.directorySelection) != nil {
		return DirectoryProvisioningResult{}, ErrConflict
	}
	if err := check.begin(ctx, s.store.pool, app.DingTalkApplication); err != nil {
		return DirectoryProvisioningResult{}, err
	}
	timeout, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	field := directory.Username{Source: app.UsernameSource}
	employee, err := provider.VerifyMember(timeout, app.CorpID, app.ClientID, app.Secret, check.Union, &field)
	if err != nil {
		return DirectoryProvisioningResult{}, s.directoryFailure(ctx, app.DingTalkApplication, err)
	}
	if employee.UnionID != check.Union || employee.UserID != check.User {
		return DirectoryProvisioningResult{}, ErrConflict
	}
	var outcome DirectoryProvisioningResult
	err = pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := s.authorizeSource(ctx, tx, p, org, app.ProviderID, true); err != nil {
			return err
		}
		if preview != nil {
			if err := checkDirectoryRelease(ctx, tx, app.ProviderID, check.Union, check.Order); err != nil {
				return err
			}
			if err := check.validate(ctx, tx, app.ProviderID); err != nil {
				return err
			}
			var current bool
			err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM dingtalk_applications WHERE provider_id=$1 AND revision=$2 AND enabled AND authorization_status='active' AND last_revocation_revision=$3),
 EXISTS(SELECT FROM authentication_factors f JOIN member_auth_factor_bindings b ON b.authentication_factor_id=f.id
 WHERE f.provider_id=$1 AND f.subject=$4 AND b.organization_id=$5 AND b.status='active')`, app.ProviderID, app.Revision, app.lastRevocationRevision, check.Union, keyOf[Organization](org)).Scan(&current, &preview.Reuse)
			if err != nil {
				return err
			}
			if !current {
				return ErrConflict
			}
			if preview.Reuse {
				var member, factor string
				err = tx.QueryRow(ctx, `SELECT b.member_id::text,f.id::text FROM authentication_factors f JOIN member_auth_factor_bindings b ON b.authentication_factor_id=f.id
 WHERE f.provider_id=$1 AND f.subject=$2 AND b.organization_id=$3 AND b.status='active'`, app.ProviderID, check.Union, org).Scan(&member, &factor)
				if err != nil {
					return storageError(err)
				}
				preview.memberID = member
				if _, err = MemberEvidence(ctx, tx, factor, member, org); err != nil {
					return ErrConflict
				}
			} else {
				preview.proposed = app.Provider().proposedUsername(field.Value).Username
				preview.UsernamePreview, err = app.Provider().previewUsername(ctx, tx, org, field.Value)
			}
			return err
		}
		result, err := s.dingTalk.resolveEmployee(ctx, tx, app.DingTalkApplication, employee, field.Value, time.Now().UTC(), check.Order, nil, &check)
		if err != nil {
			return err
		}
		outcome = DirectoryProvisioningResult{MemberID: result.memberID, Created: result.created}
		if result.created {
			outcome.UsernameIssue = result.username.Reason
			return managementEvent(ctx, tx, p, org, result.memberID, "member.directoryProvision", map[string]string{"providerId": app.ProviderID, "usernameIssue": result.username.Reason}, nil)
		}
		return nil
	})
	if err != nil {
		return DirectoryProvisioningResult{}, err
	}
	return outcome, nil
}
