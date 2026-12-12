package identity

import (
	"crypto/sha256"
	"encoding/json"
)

const currentRequestHash = 2

func hashRequest(payload any) ([sha256.Size]byte, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(data), nil
}

// Only historical enrollments included a caller-selected binding ID.
func enrollmentHash(version int16, key, name string, factor FactorID, binding string) ([sha256.Size]byte, error) {
	switch version {
	case 1:
		return hashRequest(struct {
			Key     string `json:"idempotencyKey"`
			Name    string `json:"name"`
			Binding string `json:"bindingId"`
			Factor  string `json:"authenticationFactorId"`
		}{key, name, binding, ResourceUUID(factor.value.Bytes).encodeV1(FactorKind)})
	case 2:
		return hashRequest([]any{"MemberID enrollment v2", key, name, factor.canonicalUUID()})
	default:
		return [sha256.Size]byte{}, ErrConflict
	}
}

func memberUpdateHash(version int16, org OrganizationID, member MemberID, change MemberChange, oldOrg, oldMember *string) ([sha256.Size]byte, error) {
	switch version {
	case 1:
		organizationID := ResourceUUID(org.value.Bytes).encodeV1(OrganizationKind)
		memberID := ResourceUUID(member.value.Bytes).encodeV1(MemberKind)
		// Schema 38 retained pre-cutover names for system identities.
		if oldOrg != nil && oldMember != nil {
			organizationID, memberID = *oldOrg, *oldMember
		}
		return hashRequest(struct {
			OrganizationID string       `json:"organizationId"`
			MemberID       string       `json:"memberId"`
			Change         MemberChange `json:"change"`
		}{organizationID, memberID, change})
	case 2:
		return hashRequest([]any{"MemberID member update v2", org.canonicalUUID(), member.canonicalUUID(), change.DisplayName, change.ManualBlocked})
	default:
		return [sha256.Size]byte{}, ErrConflict
	}
}
