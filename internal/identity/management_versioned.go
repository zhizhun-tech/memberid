package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

// The versioned representation retains integration response shapes. Its operations
// resolve the same current principal and resource permissions as the console.
func (service *ManagementService) MemberRecord(ctx context.Context, p Principal, org, member string) (Member, error) {
	if err := service.store.authorizeManagementRead(ctx, p, memberResource.require(actionGet, org, member)); err != nil {
		return Member{}, err
	}
	return service.store.Member(ctx, ParseKey[Organization](org), ParseKey[Member](member))
}

func (service *ManagementService) MemberRecords(ctx context.Context, p Principal, org, after string, limit int, filter MemberDirectoryFilter) (Page[Member], error) {
	// Filtering by administrator status also discloses assignments.
	if filter.Administrator != "" {
		if err := service.store.authorizeManagementRead(ctx, p, memberReadRequirements(org, "")...); err != nil {
			return Page[Member]{}, err
		}
	} else if err := service.store.authorizeManagementRead(ctx, p, membersResource.require(actionList, org)); err != nil {
		return Page[Member]{}, err
	}
	return service.store.MemberDirectory(ctx, org, after, limit, filter)
}

func (service *ManagementService) Bindings(ctx context.Context, p Principal, org, member string) ([]Binding, error) {
	if err := service.store.authorizeManagementRead(ctx, p, bindingsResource.require(actionList, org, member)); err != nil {
		return nil, err
	}
	return service.store.Bindings(ctx, org, member)
}

func (service *ManagementService) MemberEmail(ctx context.Context, p Principal, org, member string) (MemberEmail, error) {
	if err := service.store.authorizeManagementRead(ctx, p, memberEmailResource.require(actionGet, org, member)); err != nil {
		return MemberEmail{}, err
	}
	return readMemberEmail(ctx, service.store.pool, org, member)
}

func (service *ManagementService) Eligibility(ctx context.Context, p Principal, org, member, factor, kind string) (Eligibility, error) {
	if err := service.store.authorizeManagementRead(ctx, p, bindingsResource.require(actionList, org, member)); err != nil {
		return Eligibility{}, err
	}
	return service.store.Eligibility(ctx, org, member, factor, kind)
}

func (service *ManagementService) Factor(ctx context.Context, p Principal, factor string) (Factor, error) {
	if err := service.store.authorizeManagementRead(ctx, p, factorResource.require(actionGet, factor)); err != nil {
		return Factor{}, err
	}
	return service.store.Factor(ctx, ParseKey[Factor](factor))
}

func (service *ManagementService) MemberUpdate(ctx context.Context, p Principal, org, member, update string) (MemberUpdateReceipt, error) {
	if err := service.store.authorizeManagementRead(ctx, p, memberResource.require(actionGet, org, member)); err != nil {
		return MemberUpdateReceipt{}, err
	}
	return service.store.MemberUpdate(ctx, org, member, update)
}

func (service *ManagementService) EligibleMemberIDs(ctx context.Context, p Principal, org string, ids []string) ([]string, error) {
	if p.kind == directoryApplicationPrincipal {
		var result []string
		err := service.withMemberDirectory(ctx, p, org, true, func(tx pgx.Tx) error {
			var err error
			result, err = eligibleMemberIDs(ctx, tx, org, ids)
			return err
		})
		return result, err
	}
	if err := service.store.authorizeManagementRead(ctx, p, membersResource.require(actionList, org)); err != nil {
		return nil, err
	}
	return service.store.EligibleMemberIDs(ctx, org, ids)
}

func (service *ManagementService) OwnedOIDCApplication(ctx context.Context, p Principal, org, id string) (OIDCApplication, error) {
	if err := service.store.authorizeManagementRead(ctx, p, organizationOIDCClientsResource.require(actionList, org)); err != nil {
		return OIDCApplication{}, err
	}
	reg, err := service.store.OIDCClient(ctx, id)
	if err == nil && reg.OwnerOrganizationID != org {
		return OIDCApplication{}, ErrNotFound
	}
	return reg.Application(), err
}

func (service *ManagementService) DingTalkApplication(ctx context.Context, p Principal, org string) (DingTalkApplication, error) {
	if err := service.store.authorizeManagementRead(ctx, p, providersResource.require(actionList, org)); err != nil {
		return DingTalkApplication{}, err
	}
	if service.dingTalk == nil {
		return DingTalkApplication{}, ErrProviderUnavailable
	}
	return service.dingTalk.Inspect(ctx, org)
}

func (service *ManagementService) ConfigureDingTalkApplication(ctx context.Context, p Principal, org string, input DingTalkApplicationInput) (DingTalkApplication, error) {
	current, err := service.DingTalkApplication(ctx, p, org)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return DingTalkApplication{}, err
	}
	if !dingtalk.ValidCredentials(input.CorpID, input.ClientID, input.ClientSecret) {
		return DingTalkApplication{}, ErrInvalid
	}
	if err := authorizeAll(ctx, service.store.pool, p, providerWriteRequirements(org, "dingtalk", current.ProviderID, false)...); err != nil {
		return DingTalkApplication{}, err
	}
	return service.dingTalk.configure(ctx, p, org, current.ProviderID, ProviderInput{TenantID: input.CorpID, ClientID: input.ClientID, ClientSecret: input.ClientSecret, ExpectedRevision: input.ExpectedRevision}, false)
}

func (service *ManagementService) BindFactor(ctx context.Context, p Principal, org, member, factor string) (Binding, error) {
	if !p.management() {
		return Binding{}, ErrForbidden
	}
	return service.store.bindFactor(ctx, p, ParseKey[Organization](org), ParseKey[Member](member), ParseKey[Factor](factor))
}

func (service *ManagementService) RevokeBinding(ctx context.Context, p Principal, org, member, factor string) error {
	if err := service.store.authorizeManagementRead(ctx, p, bindingsResource.require(actionList, org, member)); err != nil {
		return err
	}
	err := service.store.revokeBinding(ctx, p, ParseKey[Organization](org), ParseKey[Member](member), ParseKey[Factor](factor))
	// Only platform administrators can look up arbitrary factor IDs.
	if errors.Is(err, ErrNotFound) {
		if denied := service.store.authorizeManagementRead(ctx, p, factorResource.require(actionGet, factor)); denied != nil {
			return denied
		}
	}
	return err
}

func (service *ManagementService) UpdateMemberOnce(ctx context.Context, p Principal, org, member, update string, change MemberChange) (MemberUpdateReceipt, bool, error) {
	if !p.management() {
		return MemberUpdateReceipt{}, false, ErrForbidden
	}
	return service.store.updateMemberOnce(ctx, p, org, member, update, change)
}
