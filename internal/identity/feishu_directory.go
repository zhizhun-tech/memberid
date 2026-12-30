package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"strings"
	"time"
)

type feishuDirectory interface {
	SearchEmployees(context.Context, string, string, string, string) ([]feishu.Employee, string, error)
	Employee(context.Context, string, string, string, *directory.Fields) (feishu.Employee, error)
}

type feishuSource struct {
	feishuApplication
	directory feishuDirectory
	secret    string
	lifecycle int64
}

func (s *ManagementService) feishuSource(ctx context.Context, p Principal, org, id string, write bool) (feishuSource, error) {
	var src feishuSource
	if err := s.authorizeSource(ctx, s.store.pool, p, org, id, write); err != nil {
		return src, err
	}
	if s.feishu == nil {
		return src, ErrProviderUnavailable
	}
	provider, ok := s.feishu.provider.(feishuDirectory)
	if !ok {
		return src, ErrProviderUnavailable
	}
	src.directory = provider
	app, err := s.feishu.lookup(ctx, s.store.pool, org, id)
	if err != nil {
		return src, err
	}
	o, err := s.store.Organization(ctx, ParseKey[Organization](org))
	if err != nil {
		return src, err
	}
	if o.Status != "enabled" || !app.Enabled || app.AuthorizationStatus != "active" {
		return src, ErrIneligible
	}
	src.feishuApplication = app
	src.lifecycle = o.lifecycleRevision
	src.secret, err = s.feishu.secret(app)
	return src, err
}
func (src feishuSource) selectionAAD() []byte {
	aad, _ := json.Marshal([]any{"MemberID Feishu directory selection", src.organizationID, src.ID, src.ClientID, src.TenantID, src.Revision, src.authorizationRevision, src.lifecycle})
	return aad
}
func (src feishuSource) search(ctx context.Context, q string, offset int) ([]feishu.Employee, bool, error) {
	token := ""
	return matchingPage(ctx, offset, func(int) ([]feishu.Employee, bool, error) {
		items, next, err := src.directory.SearchEmployees(ctx, src.ClientID, src.secret, q, token)
		token = next
		return items, next != "", err
	}, func(e feishu.Employee) bool {
		return validText(e.OpenID, 256) && employeeMatch(q, e.OpenID, e.JobNumber, append(e.Names, e.Name)...)
	})
}
func (s *ManagementService) SearchFeishuEmployees(ctx context.Context, p Principal, org, id, q string, offset int) (DirectorySearch, error) {
	var result DirectorySearch
	if !validText(q, 128) || offset < 0 || offset > 10000 {
		return result, ErrInvalid
	}
	src, err := s.feishuSource(ctx, p, org, id, false)
	if err != nil {
		return result, err
	}
	timeout, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	order, err := directoryObservation(ctx, s.store.pool)
	if err != nil {
		return result, err
	}
	pick := directorySelection{Order: order, Expires: time.Now().UTC().Add(5 * time.Minute)}
	items, more, err := src.search(timeout, strings.TrimSpace(q), offset)
	if err != nil {
		return result, err
	}
	now, err := s.feishuSource(ctx, p, org, id, false)
	if err != nil {
		return result, err
	}
	aad := src.selectionAAD()
	if string(aad) != string(now.selectionAAD()) {
		return result, ErrConflict
	}
	result.Items = make([]DirectoryCandidate, 0, len(items))
	for _, e := range items {
		pick.User = e.OpenID
		data, _ := json.Marshal(pick)
		selection := base64.RawURLEncoding.EncodeToString(s.feishu.cipher.Seal(nil, nil, data, aad))
		result.Items = append(result.Items, DirectoryCandidate{Selection: selection, EmployeeID: e.OpenID, DisplayName: e.Name, Title: e.Title, JobNumber: e.JobNumber, Department: e.Department})
	}
	if more {
		next := offset + len(result.Items)
		result.NextOffset = &next
	}
	return result, nil
}

func (s *ManagementService) PreviewFeishuEmployee(ctx context.Context, p Principal, org, source, selection string) (DirectoryPreview, error) {
	var preview DirectoryPreview
	if !p.management() {
		return preview, ErrForbidden
	}
	_, err := s.provisionFeishu(ctx, p, org, source, selection, employeeAction{preview: &preview})
	return preview, err
}
func (s *ManagementService) ProvisionFeishuEmployee(ctx context.Context, p Principal, org, source, selection string) (DirectoryProvisioningResult, error) {
	return s.provisionFeishu(ctx, p, org, source, selection, employeeAction{})
}

func (s *ManagementService) provisionFeishu(ctx context.Context, p Principal, org, id, selection string, action employeeAction) (DirectoryProvisioningResult, error) {
	preview, review := action.preview, action.review
	var result DirectoryProvisioningResult
	src, err := s.feishuSource(ctx, p, org, id, true)
	if err != nil {
		return result, err
	}
	if len(selection) > 4096 {
		return result, ErrInvalid
	}
	blob, err := base64.RawURLEncoding.DecodeString(selection)
	if err != nil || len(blob) < s.feishu.cipher.Overhead() {
		return result, ErrInvalid
	}
	data, err := s.feishu.cipher.Open(nil, nil, blob, src.selectionAAD())
	var pick directorySelection
	if err != nil || json.Unmarshal(data, &pick) != nil || !time.Now().Before(pick.Expires) {
		return result, ErrConflict
	}

	timeout, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	field := directoryFields(ctx, s.store.pool, src.ID, src.UsernameSource)
	employee, err := src.directory.Employee(timeout, src.ClientID, src.secret, pick.User, &field)
	if err != nil {
		return result, err
	}
	if employee.OpenID != pick.User {
		return result, ErrConflict
	}
	if employee.Departed || employee.Cancelled || employee.Frozen {
		return result, ErrIneligible
	}
	observed := time.Now().UTC()
	err = pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := s.authorizeSource(ctx, tx, p, org, id, true); err != nil {
			return err
		}
		var ok bool
		err := tx.QueryRow(ctx, `SELECT o.status='enabled' AND o.lifecycle_revision=$3 AND a.revision=$4 AND a.authorization_revision=$5
 AND a.enabled AND a.authorization_status='active' AND a.tenant_key=$6 AND a.client_id=$7 AND clock_timestamp()<$8
 FROM organizations o JOIN feishu_applications a ON a.organization_id=o.id
 WHERE o.id=$1 AND a.provider_id=$2 FOR UPDATE OF o,a`, org, id, src.lifecycle, src.Revision, src.authorizationRevision, src.TenantID, src.ClientID, pick.Expires).Scan(&ok)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !ok || time.Since(observed) > time.Minute {
			return ErrConflict
		}
		if err := checkDirectoryRelease(ctx, tx, id, pick.User, pick.Order); err != nil {
			return err
		}
		if action.bind != nil {
			if employee.Waiting != "" {
				return ErrIneligible
			}
			return action.bind.attach(ctx, tx, org, "feishu", id, pick.User, observed, nil)
		}
		result.Waiting = employee.Waiting
		var memberID string
		err = tx.QueryRow(ctx, `SELECT m.id::text,b.status='active' AND f.status='active' AND NOT b.employment_departed AND NOT m.manual_block AND NOT m.external_departure
 FROM authentication_factors f JOIN member_auth_factor_bindings b ON b.authentication_factor_id=f.id JOIN members m ON m.id=b.member_id
 WHERE f.type='feishu' AND f.provider_id=$1 AND f.subject=$2 AND b.organization_id=$3 AND b.status='active' FOR UPDATE OF f,b,m`, id, pick.User, org).Scan(&memberID, &ok)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if memberID != "" && !ok {
			return ErrConflict
		}
		if review != nil && (review.MemberID != memberID || review.Waiting != employee.Waiting) {
			return ErrReviewChanged
		}
		if preview != nil {
			preview.memberID = memberID
			preview.Waiting = employee.Waiting
			preview.Reuse = memberID != ""
			if !preview.Reuse {
				preview.proposed = src.Provider.proposedUsername(field.Value).Username
				preview.UsernamePreview, err = src.Provider.previewUsername(ctx, tx, org, field.Value)
				return err
			}
			return nil
		}
		if memberID != "" {
			result.MemberID = memberID
			return nil
		}
		factor, err := ensureFactor(ctx, tx, "feishu", id, pick.User)
		if err != nil {
			return err
		}
		name := employee.Name
		if !validText(name, 128) {
			name = "Member"
		}
		member, err := insertMember(ctx, tx, ParseKey[Organization](org), name)
		if err != nil {
			return err
		}
		assigned, err := review.assign(ctx, tx, src.Provider, org, member.ID, field.Value)
		if err != nil {
			return err
		}
		b, err := insertBinding(ctx, tx, ParseKey[Organization](org), ParseKey[Member](member.ID), factor)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO feishu_memberships(binding_id,checked_at,waiting) VALUES($1,$2,$3)`, b.ID, observed, employee.Waiting); err != nil {
			return err
		}
		if employee.Waiting == "" {
			err = recordEmployment(ctx, tx, b.ID, observed, false, true)
		} else {
			_, err = tx.Exec(ctx, `UPDATE members SET creation_source='external',creation_provider_id=$2,authority_kind='external',authority_binding_id=$3 WHERE id=$1`, member.ID, id, b.ID)
		}
		if err != nil {
			return err
		}
		if err := applyDirectoryProfile(ctx, tx, b.ID, &field); err != nil {
			return err
		}
		result.Created = true
		result.MemberID = member.ID
		result.UsernameIssue = assigned.Reason
		return managementEvent(ctx, tx, p, org, member.ID, "member.directoryProvision", map[string]string{"providerId": id, "usernameIssue": assigned.Reason, "waiting": employee.Waiting}, nil)
	})
	if err != nil {
		return DirectoryProvisioningResult{}, err
	}
	return result, nil
}
