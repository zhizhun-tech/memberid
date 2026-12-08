package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

type directoryProvider interface {
	SearchEmployees(context.Context, string, string, string, string, int) ([]dingtalk.DirectoryEmployee, bool, error)
	DingTalkDirectoryProvider
}

type DirectoryCandidate struct {
	Selection   string `json:"selection"`
	DisplayName string `json:"displayName"`
	EmployeeID  string `json:"employeeId"`
	Title       string `json:"title,omitempty"`
	JobNumber   string `json:"jobNumber,omitempty"`
}
type DirectorySearch struct {
	Items      []DirectoryCandidate `json:"items"`
	NextOffset *int                 `json:"nextOffset,omitempty"`
}
type directorySelection struct {
	User, Union string
	Expires     int64
}

func (s *ManagementService) authorizeDirectory(ctx context.Context, db queryer, p Principal, org string) error {
	if !ValidID(org, OrganizationKind) {
		return ErrInvalid
	}
	if org == s.store.systemOrganizationID {
		return ErrForbidden
	}
	if p.kind == directoryApplicationPrincipal {
		target, _, err := applicationTokenAuthority(ctx, db, p)
		if err != nil {
			return err
		}
		if org != target {
			return ErrForbidden
		}
		return nil
	}
	if !p.management() {
		return ErrForbidden
	}
	return authorizeAll(ctx, db, p, membersResource.require(actionCreate, org), providersResource.require(actionList, org))
}

type DirectorySource struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

func (s *ManagementService) DingTalkDirectorySources(ctx context.Context, p Principal, org string) ([]DirectorySource, error) {
	if err := s.authorizeDirectory(ctx, s.store.pool, p, org); err != nil {
		return nil, err
	}
	rows, err := s.store.pool.Query(ctx, `SELECT a.namespace,a.display_name FROM dingtalk_applications a JOIN organizations o ON o.id=a.organization_id WHERE o.id=$1 AND o.status='enabled' AND a.enabled AND a.authorization_status='active' ORDER BY a.display_name,a.namespace`, org)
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
	o, err := s.store.Organization(ctx, org)
	if err != nil {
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

func selectionAAD(app DingTalkApplication) []byte {
	data, _ := json.Marshal([]any{"MemberID DingTalk directory selection v1", app.OrganizationID, app.Namespace, app.Revision, app.organizationRevision, app.AuthorizationRevision, app.directoryRevision})
	return data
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
	timeout, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	employees, more, err := provider.SearchEmployees(timeout, app.CorpID, app.ClientID, app.Secret, query, offset)
	if err != nil {
		return result, ErrProviderUnavailable
	}
	current, _, err := s.directorySource(ctx, p, org, app.Namespace)
	if err != nil {
		return result, err
	}
	aad := selectionAAD(app.DingTalkApplication)
	if string(aad) != string(selectionAAD(current.DingTalkApplication)) {
		return result, ErrConflict
	}
	result.Items = make([]DirectoryCandidate, 0, len(employees))
	for _, e := range employees {
		data, _ := json.Marshal(directorySelection{e.UserID, e.UnionID, time.Now().Add(5 * time.Minute).Unix()})
		selection := base64.RawURLEncoding.EncodeToString(s.dingTalk.cipher.Seal(nil, nil, data, aad))
		result.Items = append(result.Items, DirectoryCandidate{selection, e.Name, e.UserID, e.Title, e.JobNumber})
	}
	if more {
		next := offset + dingtalk.DirectoryPageSize
		result.NextOffset = &next
	}
	return result, nil
}

func (s *ManagementService) ProvisionDingTalkEmployee(ctx context.Context, p Principal, org, source, selection string) (string, error) {
	app, provider, err := s.directorySource(ctx, p, org, source)
	if err != nil {
		return "", err
	}
	if len(selection) > 4096 {
		return "", ErrInvalid
	}
	blob, err := base64.RawURLEncoding.DecodeString(selection)
	if err != nil || len(blob) < s.dingTalk.cipher.Overhead() {
		return "", ErrInvalid
	}
	data, err := s.dingTalk.cipher.Open(nil, nil, blob, selectionAAD(app.DingTalkApplication))
	var pick directorySelection
	if err != nil || json.Unmarshal(data, &pick) != nil || pick.Expires <= time.Now().Unix() {
		return "", ErrConflict
	}
	timeout, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	employee, err := provider.VerifyMember(timeout, app.CorpID, app.ClientID, app.Secret, pick.Union)
	if errors.Is(err, dingtalk.ErrNotMember) || errors.Is(err, dingtalk.ErrIdentityConflict) {
		return "", ErrConflict
	}
	if err != nil {
		return "", ErrProviderUnavailable
	}
	if employee.UnionID != pick.Union || employee.UserID != pick.User {
		return "", ErrConflict
	}
	var memberID string
	err = pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := s.authorizeDirectory(ctx, tx, p, org); err != nil {
			return err
		}
		if pick.Expires <= time.Now().Unix() {
			return ErrConflict
		}
		result, err := s.dingTalk.resolveEmployee(ctx, tx, app.DingTalkApplication, employee, time.Now().UTC(), nil, true)
		if err != nil {
			return err
		}
		memberID = result.memberID
		if result.created {
			return managementEvent(ctx, tx, p, org, memberID, "member.directoryProvision", map[string]string{"providerId": app.Namespace}, nil)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return memberID, nil
}
