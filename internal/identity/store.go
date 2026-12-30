package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// The offline schema 52 exporter and its fixtures read the original column.
func (format idFormat) organizationNameColumn() string {
	if format == source52 {
		return "name"
	}
	return "display_name"
}

func organizationColumns() string {
	return "id," + currentFormat.organizationNameColumn() + ",status,created_at,updated_at,lifecycle_revision,allow_self_service_username"
}

const memberColumns = "id,organization_id,display_name,manual_block,external_departure,created_at,updated_at"
const factorColumns = "id,type,organization_id,provider_id,subject,status,created_at,updated_at"
const bindingColumns = "id,member_id,organization_id,authentication_factor_id,factor_type,status,created_at,revoked_at"

func readOrganization(row pgx.Row, extra ...any) (Organization, error) {
	var organization Organization
	var key OrganizationID
	fields := []any{&key, &organization.DisplayName, &organization.Status, &organization.CreatedAt, &organization.UpdatedAt, &organization.lifecycleRevision, &organization.AllowSelfServiceUsername}
	err := row.Scan(append(fields, extra...)...)
	organization.ID = key.String()
	organization.CreatedAt = organization.CreatedAt.UTC()
	organization.UpdatedAt = organization.UpdatedAt.UTC()
	return organization, storageError(err)
}

func readMember(row pgx.Row) (Member, error) {
	var member Member
	err := scanMember(row, &member)
	return member, err
}

func scanMember(row pgx.Row, member *Member, extra ...any) error {
	var manual, departed bool
	var key MemberID
	var owner OrganizationID
	fields := []any{&key, &owner, &member.DisplayName, &manual, &departed, &member.CreatedAt, &member.UpdatedAt}
	err := row.Scan(append(fields, extra...)...)
	member.ID, member.OrganizationID = key.String(), owner.String()
	member.Status, member.BlockSources = "active", []string{}
	if manual {
		member.BlockSources = append(member.BlockSources, "manual")
	}
	if departed {
		member.BlockSources = append(member.BlockSources, "externalDeparture")
	}
	if len(member.BlockSources) > 0 {
		member.Status = "blocked"
	}
	member.CreatedAt, member.UpdatedAt = member.CreatedAt.UTC(), member.UpdatedAt.UTC()
	return storageError(err)
}

func readFactor(row pgx.Row) (Factor, error) {
	var factor Factor
	var key FactorID
	var owner *OrganizationID
	var provider *ProviderID
	err := row.Scan(&key, &factor.Type, &owner, &provider, &factor.Subject, &factor.Status, &factor.CreatedAt, &factor.UpdatedAt)
	factor.ID = key.String()
	if owner != nil {
		factor.OrganizationID = owner.String()
	}
	if provider != nil {
		factor.ProviderID = provider.String()
	}
	factor.CreatedAt, factor.UpdatedAt = factor.CreatedAt.UTC(), factor.UpdatedAt.UTC()
	return factor, storageError(err)
}

func readBinding(row pgx.Row) (Binding, error) {
	var binding Binding
	var id BindingID
	var m MemberID
	var org OrganizationID
	var f FactorID
	err := row.Scan(&id, &m, &org, &f, &binding.FactorType, &binding.Status, &binding.CreatedAt, &binding.RevokedAt)
	binding.ID = id.String()
	binding.MemberID, binding.OrganizationID, binding.FactorID = m.String(), org.String(), f.String()
	binding.CreatedAt = binding.CreatedAt.UTC()
	if binding.RevokedAt != nil {
		value := binding.RevokedAt.UTC()
		binding.RevokedAt = &value
	}
	return binding, storageError(err)
}

func (store *Store) CreateOrganization(ctx context.Context, principal Principal, name string) (Organization, error) {
	if !principal.installation() {
		return Organization{}, ErrForbidden
	}
	if !validText(name, 128) {
		return Organization{}, ErrInvalid
	}
	if err := authorizeAll(ctx, store.pool, principal, organizationsResource.require(actionCreate)); err != nil {
		return Organization{}, err
	}
	return insertOrganization(ctx, store.pool, name)
}

func (store *Store) Organization(ctx context.Context, id OrganizationID) (Organization, error) {
	if !id.Valid() {
		return Organization{}, ErrInvalid
	}
	return readOrganization(store.pool.QueryRow(ctx, "SELECT "+organizationColumns()+" FROM organizations WHERE id=$1", id))
}

func (store *Store) CreateMember(ctx context.Context, principal Principal, organizationID, name string) (Member, error) {
	if !principal.installation() {
		return Member{}, ErrForbidden
	}
	if !ValidID(organizationID, OrganizationKind) || !validText(name, 128) {
		return Member{}, ErrInvalid
	}
	if err := authorizeAll(ctx, store.pool, principal, membersResource.require(actionCreate, organizationID)); err != nil {
		return Member{}, err
	}
	return insertMember(ctx, store.pool, keyOf[Organization](organizationID), name)
}

func (store *Store) Member(ctx context.Context, organizationID OrganizationID, memberID MemberID) (Member, error) {
	if !organizationID.Valid() || !memberID.Valid() {
		return Member{}, ErrInvalid
	}
	return readMember(store.pool.QueryRow(ctx, "SELECT "+memberColumns+" FROM members WHERE id=$1 AND organization_id=$2", memberID, organizationID))
}

// UserInfoProfile reads both names in one snapshot, independently of the
// sign-in method and whether a password has been issued.
func (store *Store) UserInfoProfile(ctx context.Context, organizationID OrganizationID, memberID MemberID) (displayName, username string, err error) {
	err = store.pool.QueryRow(ctx, `SELECT display_name,
		COALESCE((SELECT f.subject`+memberLoginBinding+` AND b.status='active'),'')
		FROM members WHERE organization_id=$1 AND id=$2`, organizationID, memberID).Scan(&displayName, &username)
	return displayName, username, storageError(err)
}

// Manual blocking and provider departure are independent evidence sources.
func (store *Store) SetManualBlock(ctx context.Context, principal Principal, organizationID, memberID string, blocked bool) (Member, error) {
	if !principal.installation() {
		return Member{}, ErrForbidden
	}
	return store.UpdateMember(ctx, principal, organizationID, memberID, MemberChange{ManualBlocked: &blocked})
}

// EnsureFactor records provider-verified evidence; it never infers a Member binding.
func (store *Store) EnsureFactor(ctx context.Context, kind, providerID, subject string) (Factor, error) {
	return ensureFactor(ctx, store.pool, kind, providerID, subject)
}

type queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func ensureFactor(ctx context.Context, database queryer, kind, providerID, subject string) (Factor, error) {
	if !validFactorType(kind) || kind == "password" || (kind == "phone" && providerID != "" || kind != "phone" && !validProviderID(providerID)) || !validText(subject, 512) {
		return Factor{}, ErrInvalid
	}
	factor, err := insertFactor(ctx, database, kind, nil, OptionalKey[Provider](providerID), subject)
	if err == nil && factor.Status != "active" {
		return Factor{}, ErrIneligible
	}
	return factor, err
}

func (store *Store) Factor(ctx context.Context, id FactorID) (Factor, error) {
	if !id.Valid() {
		return Factor{}, ErrInvalid
	}
	return readFactor(store.pool.QueryRow(ctx, "SELECT "+factorColumns+" FROM authentication_factors WHERE id=$1", id))
}

// BindFactor is an explicit trusted operation, not proof of successful authentication.
// A released directory factor is disabled and can never be bound again.
func (store *Store) BindFactor(ctx context.Context, principal Principal, organizationID, memberID, factorID string) (Binding, error) {
	if !principal.installation() {
		return Binding{}, ErrForbidden
	}
	return store.bindFactor(ctx, principal, ParseKey[Organization](organizationID), ParseKey[Member](memberID), ParseKey[Factor](factorID))
}

func (store *Store) bindFactor(ctx context.Context, principal Principal, organizationID OrganizationID, memberID MemberID, factorID FactorID) (Binding, error) {
	if !organizationID.Valid() || !memberID.Valid() || !factorID.Valid() {
		return Binding{}, ErrInvalid
	}
	var result Binding
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		if err := managementLock(ctx, transaction); err != nil {
			return err
		}
		if err := authorizeAll(ctx, transaction, principal, bindingsResource.require(actionCreate, organizationID.String(), memberID.String())); err != nil {
			return err
		}
		// Serialize external bindings with source deletion and login admission.
		var lockedOrganization OrganizationID
		if err := transaction.QueryRow(ctx, "SELECT id FROM organizations WHERE id=$1 FOR SHARE", organizationID).Scan(&lockedOrganization); err != nil {
			return storageError(err)
		}
		factor, err := readFactor(transaction.QueryRow(ctx, "SELECT "+factorColumns+" FROM authentication_factors WHERE id=$1 FOR UPDATE", factorID))
		if err != nil {
			return err
		}
		if factor.Status != "active" {
			return ErrIneligible
		}
		switch factor.Type {
		case "password":
			return ErrInvalid
		case "dingtalk":
			var configured bool
			if err := transaction.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM dingtalk_applications WHERE organization_id=$1 AND provider_id=$2 AND enabled AND authorization_status='active')", organizationID, factor.ProviderID).Scan(&configured); err != nil {
				return err
			}
			if !configured {
				return ErrIneligible
			}
		case "feishu":
			var configured bool
			if err := transaction.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM feishu_applications WHERE organization_id=$1 AND provider_id=$2 AND enabled AND authorization_status='active')", organizationID, factor.ProviderID).Scan(&configured); err != nil {
				return err
			}
			if !configured || organizationID.String() == store.systemOrganizationID {
				return ErrIneligible
			}
		}
		var existingMember MemberID
		if err := transaction.QueryRow(ctx, "SELECT id FROM members WHERE id=$1 AND organization_id=$2", memberID, organizationID).Scan(&existingMember); err != nil {
			return storageError(err)
		}
		var created bool
		result, created, err = ensureBinding(ctx, transaction, organizationID, memberID, factor)
		if err == nil && created && principal.management() {
			return managementEvent(ctx, transaction, principal, organizationID.String(), memberID.String(), "binding.create", map[string]string{"bindingId": result.ID}, nil)
		}
		return err
	})
	return result, err
}

func (store *Store) RevokeBinding(ctx context.Context, principal Principal, organizationID, memberID, factorID string) error {
	if !principal.installation() {
		return ErrForbidden
	}
	return store.revokeBinding(ctx, principal, ParseKey[Organization](organizationID), ParseKey[Member](memberID), ParseKey[Factor](factorID))
}

func (store *Store) revokeBinding(ctx context.Context, principal Principal, organizationID OrganizationID, memberID MemberID, factorID FactorID) error {
	if !organizationID.Valid() || !memberID.Valid() || !factorID.Valid() {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		// Serialize release with admission, directory writes and authority changes.
		// Take the organization lock before the factor, binding or directory row.
		if _, err := tx.Exec(ctx, `SELECT id FROM organizations WHERE id=$1
 AND EXISTS (SELECT FROM authentication_factors WHERE id=$2 AND type IN ('dingtalk','feishu'))
 FOR NO KEY UPDATE`, organizationID, factorID); err != nil {
			return err
		}
		var bindingID, factorType, status string
		if err := tx.QueryRow(ctx, "SELECT id::text,factor_type,status FROM member_auth_factor_bindings WHERE member_id=$1 AND organization_id=$2 AND authentication_factor_id=$3 FOR UPDATE", memberID, organizationID, factorID).Scan(&bindingID, &factorType, &status); err != nil {
			return storageError(err)
		}
		resource := bindingResource
		external := factorType == "dingtalk" || factorType == "feishu"
		if external {
			resource = directoryBindingResource
		}
		if err := authorizeAll(ctx, tx, principal, resource.require(actionDelete, organizationID.String(), memberID.String(), bindingID)); err != nil {
			return err
		}
		if memberID.String() == store.rootMemberID && factorType == "password" {
			return ErrForbidden
		}
		if status == "revoked" {
			return nil
		}
		if err := principal.reviewMemberLoss(ctx, tx, organizationID.String(), accessLoss{Action: "binding.revoke", Member: memberID.String(), Factor: factorID.String(), Evidence: bindingID}); err != nil {
			return err
		}
		if currentFormat != source52 {
			var governs bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM members m JOIN member_auth_factor_bindings b ON b.id=m.authority_binding_id
 WHERE m.id=$1 AND m.organization_id=$2 AND b.authentication_factor_id=$3)`, memberID, organizationID, factorID).Scan(&governs); err != nil {
				return err
			}
			if governs {
				return ErrConflict
			}
		}
		result, err := tx.Exec(ctx, "UPDATE member_auth_factor_bindings SET status='revoked',revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE member_id=$1 AND organization_id=$2 AND authentication_factor_id=$3", memberID, organizationID, factorID)
		if err != nil {
			return storageError(err)
		}
		if result.RowsAffected() != 1 {
			return ErrNotFound
		}
		if external && currentFormat != source52 {
			if _, err := tx.Exec(ctx, `UPDATE authentication_factors SET status='disabled',
 released_order=nextval('authentication_order'),updated_at=clock_timestamp() WHERE id=$1`, factorID); err != nil {
				return err
			}
			if factorType == "dingtalk" {
				if _, err := tx.Exec(ctx, `DELETE FROM dingtalk_identities i USING authentication_factors f
 WHERE f.id=$1 AND i.member_id=$2 AND i.provider_id=f.provider_id AND i.union_id=f.subject`, factorID, memberID); err != nil {
					return err
				}
			}
			if err := retireMemberAccess(ctx, tx, memberID.String(), bindingID); err != nil {
				return err
			}
		}
		return managementEvent(ctx, tx, principal, organizationID.String(), memberID.String(), "binding.revoke", map[string]string{"authenticationFactorId": factorID.String(), "bindingId": bindingID}, nil)
	})
}
