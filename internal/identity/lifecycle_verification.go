package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

// verifyReturn performs one lookup without database locks. The returned
// function records only the evidence. The reviewed action owns the return
// even when automatic rehire is enabled.
func (s *ManagementService) verifyReturn(ctx context.Context, org, id string, source EmploymentSource) (func(pgx.Tx) error, error) {
	switch source.Type {
	case "dingtalk":
		if s.dingTalk == nil {
			return nil, ErrProviderUnavailable
		}
		provider, ok := s.dingTalk.checker.(DingTalkDirectoryProvider)
		if !ok {
			return nil, ErrProviderUnavailable
		}
		snapshot, err := readDirectorySnapshot(ctx, s.store.pool, org, id)
		if err != nil {
			return nil, err
		}
		if !snapshot.authoritative || snapshot.bindingID != source.BindingID || snapshot.authorizationStatus != "active" {
			return nil, ErrIneligible
		}
		app, err := s.dingTalk.loadSource(ctx, org, source.ProviderID)
		if err != nil {
			return nil, err
		}
		fields := selectedFields(ctx, s.store.pool, source.ProviderID)
		member, departed, err := s.dingTalk.lookupEmployee(ctx, provider, app, snapshot, fields)
		if errors.Is(err, dingtalk.ErrAuthorizationDenied) {
			return nil, ErrProviderUnavailable
		}
		if err != nil {
			return nil, err
		}
		if departed {
			return nil, ErrIneligible
		}
		at := time.Now().UTC()
		return func(tx pgx.Tx) error {
			current, err := readDirectorySnapshot(ctx, tx, org, id)
			if err != nil {
				return err
			}
			if current.directoryEligibility != snapshot.directoryEligibility || current.employmentRevision != snapshot.employmentRevision || !at.Add(time.Minute).After(time.Now()) {
				return ErrConflict
			}
			// A departure for the newly verified UserID may not yet be
			// associated with this Member in the local directory.
			interrupted, err := dingTalkDepartureSince(ctx, tx, app.DingTalkApplication, snapshot.employeeID, member.UserID)
			if err != nil {
				return err
			}
			if interrupted {
				return ErrConflict
			}
			if err := recordDingTalkPresence(ctx, tx, id, app.ProviderID, snapshot.employeeID, member, at); err != nil {
				return err
			}
			if err := writeEmployment(ctx, tx, source.BindingID, at, false); err != nil {
				return err
			}
			return applyDirectoryProfile(ctx, tx, source.BindingID, fields)
		}, nil
	case "feishu":
		if s.feishu == nil {
			return nil, ErrProviderUnavailable
		}
		snapshot, err := readFeishuMembership(ctx, s.store.pool, source.BindingID, false)
		if err != nil {
			return nil, err
		}
		if snapshot.memberID != id || snapshot.organizationID != org || snapshot.providerID != source.ProviderID ||
			snapshot.bindingStatus != "active" || !snapshot.enabled || snapshot.authorizationStatus != "active" ||
			snapshot.factorStatus != "active" || org == s.store.systemOrganizationID {
			return nil, ErrIneligible
		}
		fields := selectedFields(ctx, s.store.pool, source.ProviderID)
		waiting, departed, err := s.feishu.lookupMembership(ctx, snapshot, fields)
		if errors.Is(err, feishu.ErrPermissionDenied) || errors.Is(err, feishu.ErrMembershipUnknown) {
			return nil, ErrProviderUnavailable
		}
		if err != nil {
			return nil, err
		}
		if departed || waiting != "" {
			return nil, ErrIneligible
		}
		at := time.Now().UTC()
		return func(tx pgx.Tx) error {
			current, err := readFeishuMembership(ctx, tx, source.BindingID, false)
			if err != nil {
				return err
			}
			if current != snapshot || !at.Add(time.Minute).After(time.Now()) {
				return ErrConflict
			}
			if _, err := tx.Exec(ctx, `INSERT INTO feishu_memberships(binding_id,checked_at,departed,waiting)
 VALUES($1,$2,false,'') ON CONFLICT(binding_id) DO UPDATE SET checked_at=$2,departed=false,waiting=''`, source.BindingID, at); err != nil {
				return err
			}
			if err := writeEmployment(ctx, tx, source.BindingID, at, false); err != nil {
				return err
			}
			return applyDirectoryProfile(ctx, tx, source.BindingID, fields)
		}, nil
	default:
		return nil, ErrIneligible
	}
}
