package identity

import (
	"context"
	"time"
)

// ManagementService authorizes the acting Member or application identity against
// its current management role and the operation target.
// It does not embed Store or expose raw queries, provider credentials or SQL.
type ManagementService struct {
	lookupTXT                    func(context.Context, string) ([]string, error)
	store                        *Store
	grantScopes                  GrantScopeEvaluator
	dingTalk                     *DingTalkApplications
	feishu                       *FeishuApplications
	authenticationEventRetention time.Duration
}

// NewManagementService wires the management boundary from installation-owned
// dependencies. Nil provider adapters leave that provider unavailable.
func NewManagementService(store *Store, dingTalk *DingTalkApplications, feishu *FeishuApplications, authenticationEventRetention time.Duration) *ManagementService {
	return &ManagementService{store: store, dingTalk: dingTalk, feishu: feishu, authenticationEventRetention: authenticationEventRetention}
}

func (service *ManagementService) Actor(ctx context.Context, memberID, grantID string) (ManagementActor, error) {
	return managementActor(ctx, service.store.pool, memberID, grantID)
}

func (service *ManagementService) SetAdministrator(ctx context.Context, principal Principal, organizationID, memberID string, enabled bool) error {
	if !principal.management() {
		return ErrForbidden
	}
	return service.store.setAdministrator(ctx, principal, organizationID, memberID, enabled)
}

func (service *ManagementService) EnrollOrganization(ctx context.Context, principal Principal, input OrganizationEnrollment) (EnrollmentReceipt, error) {
	if !principal.management() {
		return EnrollmentReceipt{}, ErrForbidden
	}
	return service.store.enrollOrganization(ctx, principal, input)
}

func (service *ManagementService) Enrollment(ctx context.Context, principal Principal, organizationID string) (EnrollmentReceipt, error) {
	if err := service.store.authorizeManagementRead(ctx, principal, organizationsResource.require(actionCreate)); err != nil {
		return EnrollmentReceipt{}, err
	}
	return service.store.Enrollment(ctx, organizationID)
}
