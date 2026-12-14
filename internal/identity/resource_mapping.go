package identity

import "github.com/jackc/pgx/v5/pgtype"

// ResourceMapping pairs the original prefixed ID with its underlying UUID.
// Neither conversion allocates a resource or checks that it exists.
type ResourceMapping struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	UUID string `json:"uuid"`
}

var mappingKinds = map[string]Kind{
	"organization":         OrganizationKind,
	"member":               MemberKind,
	"authenticationFactor": FactorKind,
	"application":          ApplicationKind,
	"applicationIdentity":  ApplicationIdentityKind,
	"apiResource":          APIResourceKind,
}

func MapResourceUUID(kind, uuid string) (ResourceMapping, error) {
	value := ParseRuntimeUUID(uuid)
	id := ResourceUUID(value.Bytes).encodeV1(mappingKinds[kind])
	if !value.Valid || id == "" {
		return ResourceMapping{}, ErrInvalid
	}
	return ResourceMapping{Kind: kind, ID: id, UUID: uuid}, nil
}

func MapPublicID(id string) (ResourceMapping, error) {
	for name, kind := range mappingKinds {
		if raw, ok := decodeV1(id, kind); ok {
			value := pgtype.UUID{Bytes: raw, Valid: true}
			return ResourceMapping{Kind: name, ID: id, UUID: value.String()}, nil
		}
	}
	return ResourceMapping{}, ErrInvalid
}
