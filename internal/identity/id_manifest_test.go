package identity

import (
	"bytes"
	"errors"
	"testing"
)

func TestIDManifestValidation(t *testing.T) {
	const binding = "12345678-0000-4000-8000-000000000001"
	const verifier = "12345678-0000-4000-a000-000000000002"
	const member = "019535d9-3df7-79fb-b466-fa907fa17f9b"
	entries := []IDMigrationEntry{
		{ResourceMapping: ResourceMapping{Kind: "member", UUID: member}, State: "active", IDMigrationSource: &IDMigrationSource{UUIDVersion: new(7)}},
		{ResourceMapping: ResourceMapping{Kind: "binding", UUID: binding}, State: "active", IDMigrationSource: &IDMigrationSource{UUIDVersion: new(4)}},
	}
	for i := range entries {
		if !entries[i].mapSource(entries[i].IDMigrationSource) {
			t.Fatal("invalid fixture")
		}
	}
	source := idManifestSource{SchemaVersion: 52, Issuer: "https://issuer.example.test"}
	create := func() *idManifest {
		t.Helper()
		plan, _, err := source.assign(entries, []string{verifier}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	key := bytes.Repeat([]byte{1}, 32)
	original := create()
	data, err := original.encode(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeIDManifest(data, key); err != nil {
		t.Fatal(err)
	}
	for _, altered := range [][]byte{
		bytes.Replace(data, []byte(original.Mappings[0].TargetUUID), []byte(verifier), 1),
		bytes.Replace(data, []byte(`"version": 1`), []byte(`"version": 1, "version": 1`), 1),
		append(bytes.Clone(data), '!'), data[:len(data)/2],
	} {
		if _, err := decodeIDManifest(altered, key); err == nil {
			t.Fatal("accepted altered manifest")
		}
	}

	// Even a correctly authenticated file must satisfy the current inventory.
	for name, edit := range map[string]func(*idManifest){
		"zero":       func(m *idManifest) { m.Mappings[0].TargetUUID = "00000000-0000-0000-0000-000000000000" },
		"version":    func(m *idManifest) { m.Mappings[0].TargetUUID = member },
		"variant":    func(m *idManifest) { m.Mappings[0].TargetUUID = "12345678-0000-4000-4000-000000000001" },
		"alias":      func(m *idManifest) { m.Mappings[0].ID = member },
		"kind":       func(m *idManifest) { m.Mappings[0].Kind = "organization" },
		"upper":      func(m *idManifest) { m.Mappings[0].TargetUUID = "12345678-0000-4000-A000-000000000010" },
		"verifier":   func(m *idManifest) { m.Mappings[0].TargetUUID = verifier },
		"occupied":   func(m *idManifest) { m.Mappings[0].TargetUUID = binding },
		"retained":   func(m *idManifest) { m.Mappings[1].TargetUUID = verifier },
		"duplicate":  func(m *idManifest) { m.Mappings = append(m.Mappings, m.Mappings[0]) },
		"incomplete": func(m *idManifest) { m.Mappings = m.Mappings[1:] },
	} {
		t.Run(name, func(t *testing.T) {
			prior := create()
			edit(prior)
			if m, _, err := source.assign(entries, []string{verifier}, prior, true); err == nil || m != nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
	if m, d, err := source.assign(entries[1:], nil, original, false); !errors.Is(err, errStaleManifest) || m != nil || len(d.Missing) != 1 || d.Missing[0] != entries[0].ResourceMapping {
		t.Fatal("dropped a reviewed reservation", err)
	}
	original.Mappings[0].Protocol = "saml"
	if m, d, err := source.assign(entries, []string{verifier}, original, false); err == nil || m != nil || len(d.Changed) != 1 || d.Changed[0] != entries[0].ResourceMapping {
		t.Fatal("silently repurposed an identity")
	}
}
