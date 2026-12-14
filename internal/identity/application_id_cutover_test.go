package identity

import (
	"slices"
	"testing"
)

func TestApplicationManifest(t *testing.T) {
	keys := []applicationKey{{"oidc", "same"}, {"saml", "same"}}
	first, err := matchApplicationIDs(keys[:1], nil, true)
	if err != nil || len(first) != 1 {
		t.Fatal("invalid initial assignment", first, err)
	}
	requireV1ID(t, first[0].NewID, ApplicationKind)
	plan, err := matchApplicationIDs(keys, first, true)
	if err != nil || len(plan) != 2 || plan[0] != first[0] || plan[0].NewID == plan[1].NewID {
		t.Fatal("invalid plan", plan, err)
	}
	requireV1ID(t, plan[1].NewID, ApplicationKind)
	if _, err := matchApplicationIDs([]applicationKey{{"unknown", "same"}}, nil, true); err == nil {
		t.Fatal("allocated an ID for an unknown protocol")
	}
	for _, invalid := range [][]ApplicationIDAssignment{
		first, {plan[0], plan[0]}, {plan[0], plan[1], {"saml", "another", "app_00jsckx0jw4bb31md670kvqht64"}},
		{plan[0], {"saml", "same", plan[0].NewID}},
		{plan[0], {"saml", "same", "invalid"}},
		{plan[0], {"saml", "same", "app_00jsckx0jw3f29fj50j3j9q3dzr"}}, // UUIDv4
		{plan[0], {"saml", "same", "app_00jsckx0jw4bb3gncxvrm7qm4pb"}}, // wrong variant
	} {
		if _, err := matchApplicationIDs(keys, invalid, false); err == nil {
			t.Fatal("accepted incomplete or ambiguous assignments", invalid)
		}
	}
	retry, err := matchApplicationIDs(keys, plan, false)
	if err != nil || !slices.Equal(retry, plan) {
		t.Fatal("retry changed plan", err)
	}
}
