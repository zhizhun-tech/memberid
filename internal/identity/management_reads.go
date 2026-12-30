package identity

import (
	"context"
	"errors"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

// Management read services authorize the complete response before querying its
// contents. Raw store queries also serve protocol and installation-only callers.
func (store *Store) managementReadActor(ctx context.Context, principal Principal) (ManagementActor, error) {
	if !principal.management() {
		return ManagementActor{}, ErrForbidden
	}
	return principal.currentManagementActor(ctx, store.pool)
}

func (store *Store) authorizeManagementRead(ctx context.Context, principal Principal, requirements ...authorization.Requirement) error {
	actor, err := store.managementReadActor(ctx, principal)
	if err != nil {
		return err
	}
	return checkManagementPermissions(managementPermissions(actor), requirements...)
}

func (service *ManagementService) Organizations(ctx context.Context, principal Principal, after string, limit int) (Page[Organization], error) {
	store := service.store
	actor, err := store.managementReadActor(ctx, principal)
	if err != nil {
		return Page[Organization]{}, err
	}
	permissions := managementPermissions(actor)
	err = checkManagementPermissions(permissions, organizationsResource.require(actionList))
	if err == nil {
		return store.Organizations(ctx, after, limit)
	}
	if !errors.Is(err, ErrForbidden) {
		return Page[Organization]{}, err
	}
	if err := checkManagementPermissions(permissions, organizationResource.require(actionGet, actor.OrganizationID)); err != nil {
		return Page[Organization]{}, err
	}
	scope := ParseKey[Organization](actor.OrganizationID)
	return store.organizationPage(ctx, &scope, after, limit)
}

type ManagementOrganization struct {
	Organization
	Slug string `json:"slug"`
}

func (service *ManagementService) Organization(ctx context.Context, principal Principal, organizationID string) (ManagementOrganization, error) {
	store := service.store
	if err := store.authorizeManagementRead(ctx, principal, organizationResource.require(actionGet, organizationID)); err != nil {
		return ManagementOrganization{}, err
	}
	var slug string
	org, err := store.readManagementOrganization(store.pool.QueryRow(ctx, "SELECT "+organizationColumns()+",available,local_password,shared_provider,COALESCE((SELECT slug FROM organization_login_slugs WHERE organization_id=organizations.id),'') FROM organizations"+statusJoin+"WHERE id=$1", keyOf[Organization](organizationID)), &slug)
	return ManagementOrganization{Organization: org, Slug: slug}, err
}

type ManagementMemberPage struct {
	Items            []Member `json:"items"`
	NextAfter        string   `json:"nextAfter"`
	AdministratorIDs []string `json:"administratorIds"`
}

func memberReadRequirements(organizationID, memberID string) []authorization.Requirement {
	if memberID == "" {
		return []authorization.Requirement{
			membersResource.require(actionList, organizationID),
			roleAssignmentsResource.require(actionList, organizationID),
		}
	}
	return []authorization.Requirement{
		memberResource.require(actionGet, organizationID, memberID),
		bindingsResource.require(actionList, organizationID, memberID),
		memberEmailResource.require(actionGet, organizationID, memberID),
		memberLifecycleResource.require(actionGet, organizationID, memberID),
		roleAssignmentsResource.require(actionList, organizationID),
	}
}

func (service *ManagementService) Members(ctx context.Context, principal Principal, organizationID, after string, limit int, filter MemberDirectoryFilter) (ManagementMemberPage, error) {
	store := service.store
	if err := store.authorizeManagementRead(ctx, principal, memberReadRequirements(organizationID, "")...); err != nil {
		return ManagementMemberPage{}, err
	}
	page, err := store.MemberDirectory(ctx, organizationID, after, limit, filter)
	if err != nil {
		return ManagementMemberPage{}, err
	}
	ids, err := store.AdministratorIDs(ctx, organizationID)
	if err != nil {
		return ManagementMemberPage{}, err
	}
	return ManagementMemberPage{Items: page.Items, NextAfter: page.NextAfter, AdministratorIDs: ids}, nil
}

type ManagementMemberDetail struct {
	DisplayNameSync  *FieldSync          `json:"displayNameSync,omitempty"`
	Lifecycle        LifecycleState      `json:"lifecycle"`
	Member           Member              `json:"member"`
	Bindings         []ManagementBinding `json:"bindings"`
	AdministratorIDs []string            `json:"administratorIds"`
	LoginUsername    string              `json:"loginUsername,omitempty"`
	PasswordUsername string              `json:"passwordUsername,omitempty"`
	Email            MemberEmail         `json:"email"`
}

func (service *ManagementService) Member(ctx context.Context, principal Principal, organizationID, memberID string) (ManagementMemberDetail, error) {
	store := service.store
	if !ValidID(memberID, MemberKind) {
		return ManagementMemberDetail{}, ErrInvalid
	}
	if err := store.authorizeManagementRead(ctx, principal, memberReadRequirements(organizationID, memberID)...); err != nil {
		return ManagementMemberDetail{}, err
	}
	var member Member
	var username, passwordUsername string
	row := store.pool.QueryRow(ctx, "SELECT "+memberColumns+
		",COALESCE((SELECT f.subject"+memberLoginBinding+"),''),COALESCE((SELECT f.subject"+memberPasswordBinding+"),'') FROM members WHERE organization_id=$1 AND id=$2",
		ParseKey[Organization](organizationID), ParseKey[Member](memberID))
	err := scanMember(row, &member, &username, &passwordUsername)
	if err != nil {
		return ManagementMemberDetail{}, err
	}
	bindings, err := store.managementBindings(ctx, member.OrganizationID, member.ID)
	if err != nil {
		return ManagementMemberDetail{}, err
	}
	ids, err := store.AdministratorIDs(ctx, organizationID)
	if err != nil {
		return ManagementMemberDetail{}, err
	}
	email, err := readMemberEmail(ctx, store.pool, organizationID, memberID)
	if err != nil {
		return ManagementMemberDetail{}, err
	}
	lifecycle, err := readLifecycle(ctx, store.pool, ParseKey[Organization](organizationID), ParseKey[Member](memberID))
	if err != nil {
		return ManagementMemberDetail{}, err
	}
	name, err := readNameSync(ctx, store.pool, organizationID, memberID)
	if err != nil {
		return ManagementMemberDetail{}, err
	}
	return ManagementMemberDetail{DisplayNameSync: name, Lifecycle: lifecycle, Member: member, Bindings: bindings, AdministratorIDs: ids, LoginUsername: username, PasswordUsername: passwordUsername, Email: email}, nil
}

func (service *ManagementService) MemberDirectory(ctx context.Context, principal Principal, after string, limit int, filter MemberDirectoryFilter) (Page[MemberDirectoryEntry], error) {
	store := service.store
	if err := store.authorizeManagementRead(ctx, principal, memberDirectoryResource.require(actionList)); err != nil {
		return Page[MemberDirectoryEntry]{}, err
	}
	return store.AllOrganizationMembers(ctx, after, limit, filter)
}

type HistoryFilter struct {
	OrganizationID string
	MemberID       string
	GroupID        string
	Action         string
	Before         int64
}

func (service *ManagementService) History(ctx context.Context, principal Principal, filter HistoryFilter) ([]ManagementEvent, error) {
	store := service.store
	actor, err := store.managementReadActor(ctx, principal)
	if err != nil {
		return nil, err
	}
	if filter.Before < 0 || filter.MemberID != "" && !ValidID(filter.MemberID, MemberKind) || filter.GroupID != "" && !ParseKey[MemberGroup](filter.GroupID).Valid() {
		return nil, ErrInvalid
	}
	switch filter.Action {
	case "", "group.create", "group.update", "group.delete", "group.member", "group.member.add", "group.member.remove":
	default:
		return nil, ErrInvalid
	}
	permissions := managementPermissions(actor)
	if filter.OrganizationID == "" {
		err := checkManagementPermissions(permissions, managementEventsResource.require(actionList))
		if err == nil {
			return store.managementEvents(ctx, filter)
		}
		if !errors.Is(err, ErrForbidden) {
			return nil, err
		}
		filter.OrganizationID = actor.OrganizationID
	}
	if err := checkManagementPermissions(permissions, organizationEventsResource.require(actionList, filter.OrganizationID)); err != nil {
		return nil, err
	}
	return store.managementEvents(ctx, filter)
}
