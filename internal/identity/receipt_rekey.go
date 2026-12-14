package identity

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
)

//go:embed receipt_rekey.sql
var receiptRekeySQL string

// stageReceiptRekey runs after matchIDManifest(..., "verify", ...) in the
// maintenance transaction, before changing any source IDs. The cutover must
// consume both projections before commit. No live table is changed here.
func stageReceiptRekey(ctx context.Context, tx pgx.Tx, verified *idManifest) error {
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE receipt_assignments (
        kind text NOT NULL, source_id uuid PRIMARY KEY, target_id uuid UNIQUE NOT NULL
        CHECK (uuid_extract_version(target_id) IS NOT DISTINCT FROM 4)
    ) ON COMMIT DROP`); err != nil {
		return err
	}
	i := 0
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"pg_temp", "receipt_assignments"},
		[]string{"kind", "source_id", "target_id"}, pgx.CopyFromFunc(func() ([]any, error) {
			for i < len(verified.Mappings) {
				m := verified.Mappings[i]
				i++
				switch m.Kind {
				case "organization", "member", "binding", "authenticationFactor":
					return []any{m.Kind, ParseRuntimeUUID(m.UUID), ParseRuntimeUUID(m.TargetUUID)}, nil
				}
			}
			return nil, nil
		}))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, receiptRekeySQL)
	return err
}
