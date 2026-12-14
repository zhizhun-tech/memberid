package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const manifestSchema = 52

type IDManifestInstallation struct {
	Issuer      string
	ProtocolKey []byte `json:"-"`
	Console     *ConsoleReference
}

type idManifestSource struct {
	SchemaVersion          int    `json:"schemaVersion"`
	Issuer                 string `json:"issuer"`
	SystemOrganizationUUID string `json:"systemOrganizationUuid"`
	RootMemberUUID         string `json:"rootMemberUuid"`
}

type idAssignment struct {
	IDMigrationEntry
	TargetUUID string `json:"targetUuid"`
}

type idManifest struct {
	Version int `json:"version"`
	idManifestSource
	VerifiersSHA256 string         `json:"verifiersSha256"`
	Mappings        []idAssignment `json:"mappings"`
}

// IDManifestChanges contains identifying information. Export it only to a
// protected file, including when verification refuses a stale manifest.
type IDManifestChanges struct {
	Added            []ResourceMapping `json:"added,omitempty"`
	Missing          []ResourceMapping `json:"missing,omitempty"`
	Changed          []ResourceMapping `json:"changed,omitempty"`
	VerifiersChanged bool              `json:"verifiersChanged"`
}

var errInvalidManifest = errors.New("invalid ID manifest or wrong installation")
var errStaleManifest = errors.New("ID manifest does not match the source inventory")

// PlanIDReassignment always inspects the frozen source, independently of the
// current service schema. Only create and reconcile can allocate new IDs.
func PlanIDReassignment(ctx context.Context, databaseURL string, installation IDManifestInstallation, action string, previous []byte) ([]byte, *IDManifestChanges, error) {
	var data []byte
	var changes *IDManifestChanges
	err := idManifestSnapshot(ctx, databaseURL, func(tx pgx.Tx) error {
		manifest, delta, err := matchIDManifest(ctx, tx, installation, action, previous)
		changes = delta
		if err != nil {
			return err
		}
		if action == "verify" {
			data = previous
			return nil
		}
		data, err = manifest.encode(installation.ProtocolKey)
		return err
	})
	if err != nil {
		return nil, changes, err
	}
	return data, changes, nil
}

func idManifestSnapshot(ctx context.Context, databaseURL string, inspect func(pgx.Tx) error) error {
	c, err := maintenanceConnection(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer c.Close(context.Background())
	return pgx.BeginTxFunc(ctx, c, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock_shared($1,$2)", databaseMaintenanceNamespace, databaseMaintenanceLock).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return ErrDatabaseBusy
		}
		return inspect(tx)
	})
}

// Run verify again inside the maintenance transaction before using any
// assignments. An earlier read-only snapshot cannot authorize a cutover.
func matchIDManifest(ctx context.Context, tx pgx.Tx, installation IDManifestInstallation, action string, previous []byte) (*idManifest, *IDManifestChanges, error) {
	if installation.Issuer == "" || len(installation.ProtocolKey) != 32 {
		return nil, nil, errInvalidManifest
	}
	db, err := databasePlan(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	if db.CurrentVersion > manifestSchema {
		return nil, nil, errors.New("ID reassignment requires the original schema 52 source")
	}
	if db.CurrentVersion != manifestSchema {
		return nil, nil, errors.New("ID reassignment requires schema 52; upgrade earlier supported sources with MemberID 0.6.0 first")
	}
	source := idManifestSource{SchemaVersion: manifestSchema, Issuer: installation.Issuer}
	err = tx.QueryRow(ctx, `SELECT s.organization_id::text,r.root_member_id::text
 FROM installation_identities r JOIN organization_login_slugs s USING(slug)
 WHERE s.slug='system' AND NOT EXISTS (SELECT FROM members WHERE id=r.root_member_id AND organization_id<>s.organization_id)`).
		Scan(&source.SystemOrganizationUUID, &source.RootMemberUUID)
	if err != nil {
		return nil, nil, err
	}
	var prior *idManifest
	switch action {
	case "create":
		if previous != nil {
			return nil, nil, errInvalidManifest
		}
	case "verify", "reconcile":
		prior, err = decodeIDManifest(previous, installation.ProtocolKey)
		if err != nil || prior.idManifestSource != source {
			return nil, nil, errInvalidManifest
		}
	default:
		return nil, nil, ErrInvalid
	}
	var inventory IDMigrationPlan
	if err := inventory.readInventory(ctx, tx, installation.Console, manifestInventory); err != nil {
		return nil, nil, err
	}
	if inventory.Blockers["consoleClientMismatch"] != 0 {
		return nil, nil, ErrConsoleRegistrationMismatch
	}
	if len(inventory.Blockers) != 0 {
		return nil, nil, errors.New("resolve blockers in the extended ID migration inventory before planning")
	}
	return source.assign(inventory.Mappings, inventory.verifiers, prior, action == "verify")
}

func (source idManifestSource) assign(entries []IDMigrationEntry, verifiers []string, prior *idManifest, verify bool) (*idManifest, *IDManifestChanges, error) {
	// Verifiers arrive in UUID order. Their IDs take up slots but are never exported.
	digest := sha256.Sum256([]byte(strings.Join(verifiers, "\n")))
	plan := &idManifest{Version: 1, idManifestSource: source, VerifiersSHA256: hex.EncodeToString(digest[:])}
	used := make(map[string]bool, len(entries)+len(verifiers))
	for _, id := range verifiers {
		used[id] = true
	}
	current := make(map[ResourceMapping]IDMigrationEntry, len(entries))
	for _, entry := range entries {
		if used[entry.UUID] {
			return nil, nil, errInvalidManifest
		}
		used[entry.UUID] = true
		current[entry.ResourceMapping] = entry
	}
	// Reserve every reviewed destination before allocating any additions.
	targets := make(map[ResourceMapping]string, len(entries))
	delta := new(IDManifestChanges)
	incompatible := false
	if prior != nil {
		delta.VerifiersChanged = prior.VerifiersSHA256 != plan.VerifiersSHA256
		for _, row := range prior.Mappings {
			key := row.ResourceMapping
			entry, ok := current[key]
			if !ok {
				delta.Missing = append(delta.Missing, key)
				continue
			}
			if row.Collision || targets[key] != "" {
				return nil, nil, errInvalidManifest
			}
			targets[key] = row.TargetUUID
			// A protocol or identity change (for example, a client becoming
			// a reservation) must never repurpose a reviewed destination.
			if row.Protocol != entry.Protocol || !reflect.DeepEqual(row.IDMigrationSource, entry.IDMigrationSource) {
				delta.Changed = append(delta.Changed, key)
				incompatible = true
				continue
			}
			if entry.State != row.State || entry.SourceSHA256 != row.SourceSHA256 {
				delta.Changed = append(delta.Changed, key)
			}
			if entry.Action == "retain" {
				if row.TargetUUID != entry.UUID {
					return nil, nil, errInvalidManifest
				}
			} else {
				id := ParseRuntimeUUID(row.TargetUUID)
				if !id.Valid || id.Bytes[6]>>4 != 4 || id.Bytes[8]>>6 != 2 || used[row.TargetUUID] {
					return nil, nil, errInvalidManifest
				}
				used[row.TargetUUID] = true
			}
		}
	}
	for _, entry := range entries {
		if targets[entry.ResourceMapping] == "" {
			delta.Added = append(delta.Added, entry.ResourceMapping)
		}
	}
	if incompatible {
		return nil, delta, errors.New("source identity changed; cannot transfer a reviewed assignment")
	}
	if len(delta.Missing) > 0 || verify && (len(delta.Added)+len(delta.Changed) > 0 || delta.VerifiersChanged) {
		return nil, delta, errStaleManifest
	}
	if verify {
		return prior, delta, nil
	}
	for _, entry := range entries {
		target := targets[entry.ResourceMapping]
		if target == "" {
			target = entry.UUID
			if entry.Action == "rekey" {
				value, err := newUUIDv4()
				if err != nil {
					return nil, nil, err
				}
				target = pgtype.UUID{Bytes: value, Valid: true}.String()
				if used[target] {
					return nil, nil, errors.New("new resource UUID collided with a reserved ID")
				}
				used[target] = true
			}
		}
		plan.Mappings = append(plan.Mappings, idAssignment{entry, target})
	}
	return plan, delta, nil
}

// Authenticate the canonical encoding, including every source and target.
// Do not accept alternative JSON representations or duplicate object keys.
type signedIDManifest struct {
	idManifest
	MAC string `json:"hmacSha256"`
}

func (m *idManifest) encode(key []byte) ([]byte, error) {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("memberid/id-reassignment/v1\x00"))
	if err := json.NewEncoder(mac).Encode(m); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(signedIDManifest{*m, hex.EncodeToString(mac.Sum(nil))}, "", "  ")
	return append(data, '\n'), err
}

func decodeIDManifest(data, key []byte) (*idManifest, error) {
	var signed signedIDManifest
	if json.Unmarshal(data, &signed) != nil || signed.Version != 1 || len(signed.Mappings) == 0 {
		return nil, errInvalidManifest
	}
	canonical, err := signed.encode(key)
	if err != nil || !hmac.Equal(canonical, data) {
		return nil, errInvalidManifest
	}
	return &signed.idManifest, nil
}
