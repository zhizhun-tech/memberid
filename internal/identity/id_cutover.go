package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// IDCutover carries separately reviewed inputs from the maintenance operator.
// VerifyConsole must compare the staged settings with the protected backup.
type IDCutover struct {
	Installation      IDManifestInstallation
	Manifest          []byte
	Digest            [sha256.Size]byte
	QuietSince        time.Time
	ConsoleSecretHash string
	VerifyConsole     func(target string) error
	SaveReport        func(report []APIReviewRequired) error
}

func applyIDCutover(ctx context.Context, tx pgx.Tx, prepared UpgradePreparation) error {
	in := prepared.Cutover
	if in == nil || len(in.Manifest) == 0 || sha256.Sum256(in.Manifest) != in.Digest {
		return errors.New("schema 53 requires a reviewed ID manifest and matching SHA-256 digest")
	}
	if in.Installation.Console != nil {
		if in.VerifyConsole == nil {
			return ErrConsoleRegistrationMismatch
		}
		target, err := plannedConsoleID(ctx, tx, in.Installation, in.Manifest, in.ConsoleSecretHash)
		if err != nil {
			return err
		}
		if err := in.VerifyConsole(target); err != nil {
			return err
		}
	}
	verified, err := retireAuthenticationState(ctx, tx, in.Installation, in.Manifest, in.Digest, in.QuietSince)
	if err != nil {
		return err
	}
	if err := stageReceiptRekey(ctx, tx, verified); err != nil {
		return err
	}
	if err := applyProviderCredentials(ctx, tx, verified, prepared.ProviderKey); err != nil {
		return err
	}
	// Install the kind registry and detach evidence projections while all
	// permanent keys still have their source values.
	if _, err := tx.Exec(ctx, "SET CONSTRAINTS ALL IMMEDIATE"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, registrySchema); err != nil {
		return err
	}
	if err := rekeyEventReferences(ctx, tx, verified); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, rekeyPrepare); err != nil {
		return err
	}
	_, err = tx.CopyFrom(ctx, pgx.Identifier{"pg_temp", "rekey_ids"}, []string{"source_id", "kind", "target_id"}, pgx.CopyFromSlice(len(verified.Mappings), func(i int) ([]any, error) {
		row := verified.Mappings[i]
		kind := row.Kind
		if kind == "application" {
			switch row.Protocol {
			case "oidc":
				kind = "oidcApplication"
			case "saml":
				kind = "samlServiceProvider"
			case "":
				kind = "reservedApplication"
			default:
				return nil, errInvalidManifest
			}
		}
		return []any{ParseRuntimeUUID(row.UUID), kind, ParseRuntimeUUID(row.TargetUUID)}, nil
	}))
	if err != nil {
		return err
	}
	required, err := applyAPIReviews(ctx, tx, verified)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, rekeyApply); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, uuidChecks); err != nil {
		return err
	}
	if len(required) > 0 {
		if in.SaveReport == nil {
			return errors.New("renewed API review required; provide a protected report destination")
		}
		return in.SaveReport(required)
	}
	return nil
}
