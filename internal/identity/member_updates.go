package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// MemberUpdateReceipt is the immutable result of one accepted update. Its Member
// snapshot is historical evidence, not a current eligibility observation.
type MemberUpdateReceipt struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organizationId"`
	MemberID       string    `json:"memberId"`
	Member         Member    `json:"member"`
	CreatedAt      time.Time `json:"createdAt"`
}

func (store *Store) MemberUpdate(ctx context.Context, organizationID, memberID, updateID string) (MemberUpdateReceipt, error) {
	var receipt MemberUpdateReceipt
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) || !ValidUUID(updateID) {
		return receipt, ErrInvalid
	}
	org, member := keyOf[Organization](organizationID), keyOf[Member](memberID)
	row := store.pool.QueryRow(ctx, memberUpdateQuery()+" AND organization_id=$2 AND member_id=$3", updateID, org, member)
	return readMemberUpdate(row, organizationID, memberID, nil)
}

// The final two UUIDs are the original digest inputs. The cutover projects
// source_organization_id and source_member_id here instead of the live keys.
func memberUpdateQuery() string {
	source := "coalesce(source_organization_id,organization_id),coalesce(source_member_id,member_id)"
	if currentFormat == source52 {
		source = "organization_id,member_id"
	}
	return `SELECT organization_id=$2 AND member_id=$3,
    request_hash,request_hash_version,response,original_organization_id,original_member_id,
    ` + source + ` FROM member_updates WHERE id=$1`
}

// Both lookup and replay return the accepted snapshot. Only the four typed
// identity fields move. Free text, timestamps and block sources stay historical.
func readMemberUpdate(row pgx.Row, org, member string, change *MemberChange) (MemberUpdateReceipt, error) {
	var receipt MemberUpdateReceipt
	var sameTarget bool
	var accepted, response []byte
	var oldOrg, oldMember *string
	var sourceOrg OrganizationID
	var sourceMember MemberID
	var version int16
	err := row.Scan(&sameTarget, &accepted, &version, &response, &oldOrg, &oldMember, &sourceOrg.value, &sourceMember.value)
	if err != nil {
		return receipt, storageError(err)
	}
	if !sameTarget {
		if change == nil {
			return receipt, ErrNotFound
		}
		return receipt, ErrConflict
	}
	if change != nil {
		fingerprint, err := memberUpdateHash(version, sourceOrg, sourceMember, *change, oldOrg, oldMember)
		if err != nil || !bytes.Equal(accepted, fingerprint[:]) {
			return receipt, ErrConflict
		}
	}
	if err := json.Unmarshal(response, &receipt); err != nil {
		return MemberUpdateReceipt{}, err
	}
	format := canonical
	if ResourceUUID(sourceOrg.value.Bytes).isUUIDv7() {
		format = source52
	}
	if receipt.OrganizationID != sourceOrg.format(format) ||
		receipt.MemberID != sourceMember.format(format) ||
		receipt.Member.OrganizationID != receipt.OrganizationID || receipt.Member.ID != receipt.MemberID {
		return MemberUpdateReceipt{}, ErrConflict
	}
	receipt.OrganizationID, receipt.MemberID = org, member
	receipt.Member.OrganizationID, receipt.Member.ID = org, member
	return receipt, nil
}

// UpdateMemberOnce atomically records the result alongside the update. An exact
// retry returns the saved result without applying the change again, even after
// later updates or provider departure events.
func (store *Store) UpdateMemberOnce(ctx context.Context, principal Principal, organizationID, memberID, updateID string, change MemberChange) (MemberUpdateReceipt, bool, error) {
	if !principal.installation() {
		return MemberUpdateReceipt{}, false, ErrForbidden
	}
	return store.updateMemberOnce(ctx, principal, organizationID, memberID, updateID, change)
}

func (store *Store) updateMemberOnce(ctx context.Context, principal Principal, organizationID, memberID, updateID string, change MemberChange) (MemberUpdateReceipt, bool, error) {
	var receipt MemberUpdateReceipt
	org, memberKey := ParseKey[Organization](organizationID), ParseKey[Member](memberID)
	if !org.Valid() || !memberKey.Valid() || !ValidUUID(updateID) || !validMemberChange(change) {
		return receipt, false, ErrInvalid
	}
	updateID = strings.ToLower(updateID)
	created := false
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		requirements, err := memberUpdateRequirements(organizationID, memberID, change)
		if err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, requirements...); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "memberid:member-update:"+updateID); err != nil {
			return err
		}
		row := tx.QueryRow(ctx, memberUpdateQuery(), updateID, org, memberKey)
		receipt, err = readMemberUpdate(row, organizationID, memberID, &change)
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		fingerprint, err := memberUpdateHash(currentRequestHash, org, memberKey, change, nil, nil)
		if err != nil {
			return err
		}
		previous, err := managementPrevious(ctx, tx, organizationID, memberID, "member.update")
		if err != nil {
			return err
		}
		member, err := updateMember(ctx, tx, &principal, organizationID, memberID, change)
		if err != nil {
			return err
		}
		receipt = MemberUpdateReceipt{ID: updateID, OrganizationID: organizationID, MemberID: memberID, Member: member, CreatedAt: member.UpdatedAt}
		if err := managementEvent(ctx, tx, principal, organizationID, memberID, "member.update", change, previous); err != nil {
			return err
		}
		response, err := json.Marshal(receipt)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO member_updates(id,organization_id,member_id,request_hash,response,created_at,request_hash_version) VALUES($1,$2,$3,$4,$5,$6,$7)", updateID, org, memberKey, fingerprint[:], response, receipt.CreatedAt, currentRequestHash)
		created = err == nil
		return storageError(err)
	})
	if err != nil {
		return MemberUpdateReceipt{}, false, err
	}
	return receipt, created, nil
}
