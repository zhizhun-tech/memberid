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
	var response []byte
	err := store.pool.QueryRow(ctx, "SELECT response FROM member_updates WHERE id=$1 AND organization_id=$2 AND member_id=$3", updateID, keyOf[Organization](organizationID), keyOf[Member](memberID)).Scan(&response)
	if err != nil {
		return receipt, storageError(err)
	}
	err = json.Unmarshal(response, &receipt)
	return receipt, err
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
		var accepted, response []byte
		var oldOrg, oldMember *string
		var version int16
		var sameTarget bool
		err = tx.QueryRow(ctx, `SELECT request_hash,request_hash_version,response,original_organization_id,original_member_id,
            organization_id=$2 AND member_id=$3 FROM member_updates WHERE id=$1`, updateID, org, memberKey).Scan(&accepted, &version, &response, &oldOrg, &oldMember, &sameTarget)
		if err == nil {
			if !sameTarget {
				return ErrConflict
			}
			fingerprint, err := memberUpdateHash(version, org, memberKey, change, oldOrg, oldMember)
			if err != nil {
				return err
			}
			if !bytes.Equal(accepted, fingerprint[:]) {
				return ErrConflict
			}
			return json.Unmarshal(response, &receipt)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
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
		member, err := updateMember(ctx, tx, organizationID, memberID, change)
		if err != nil {
			return err
		}
		receipt = MemberUpdateReceipt{ID: updateID, OrganizationID: organizationID, MemberID: memberID, Member: member, CreatedAt: member.UpdatedAt}
		if err := managementEvent(ctx, tx, principal, organizationID, memberID, "member.update", change, previous); err != nil {
			return err
		}
		response, err = json.Marshal(receipt)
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
