package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

func lockAccountRevision(ctx context.Context, tx pgx.Tx, p Principal, org, id, action string, revision int64) (ServiceAccount, error) {
	if err := lockServiceAccountChange(ctx, tx, p, org, id, action); err != nil {
		return ServiceAccount{}, err
	}
	account, err := readServiceAccount(tx.QueryRow(ctx, "SELECT "+serviceAccountColumns+" FROM service_accounts WHERE organization_id=$1 AND id=$2 FOR UPDATE", ParseKey[Organization](org), ParseKey[ServiceAccount](id)))
	if err != nil {
		return ServiceAccount{}, err
	}
	if account.Revision != revision || account.Status == "retired" {
		return ServiceAccount{}, ErrConflict
	}
	return account, nil
}

func retireServiceClient(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, "UPDATE resource_ids SET retired=true WHERE id=$1 AND kind='serviceClient' AND NOT retired", ParseKey[ServiceClient](id))
	return err
}

func allocateServiceClient(ctx context.Context, tx pgx.Tx) (resourceKey[ServiceClient], error) {
	client, err := newResourceKey[ServiceClient]()
	if err != nil {
		return client, err
	}
	_, err = tx.Exec(ctx, "INSERT INTO resource_ids(id,kind) VALUES($1,'serviceClient')", client)
	return client, storageError(err)
}

// The account revision fences replacement so a delayed request cannot disable a successor.
func (s *ManagementService) changeServiceClient(ctx context.Context, p Principal, org, id string, revision int64, action string, impact *string) (ServiceAccount, error) {
	var result ServiceAccount
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		before, err := lockAccountRevision(ctx, tx, p, org, id, actionStatusUpdate, revision)
		if err != nil {
			return err
		}
		if err := checkServiceImpact(ctx, tx, org, id, impact); err != nil {
			return err
		}
		client := ParseKey[ServiceClient](before.ClientID)
		var status string
		switch action {
		case "register":
			if before.Status != "active" || before.ClientID != "" && before.ClientStatus != "retired" {
				return ErrConflict
			}
			client, err = allocateServiceClient(ctx, tx)
			if err != nil {
				return err
			}
			status = "active"
		case "disable":
			if before.ClientStatus != "active" {
				return ErrConflict
			}
			status = "disabled"
		case "enable":
			if before.Status != "active" || before.ClientStatus != "disabled" {
				return ErrConflict
			}
			status = "active"
		case "retire":
			if before.ClientStatus != "active" && before.ClientStatus != "disabled" {
				return ErrConflict
			}
			if err := retireServiceClient(ctx, tx, before.ClientID); err != nil {
				return err
			}
			status = "retired"
		default:
			return ErrInvalid
		}
		result, err = readServiceAccount(tx.QueryRow(ctx, `UPDATE service_accounts SET client_id=$3,client_status=$4,
 client_revision=client_revision+1,revision=revision+1 WHERE organization_id=$1 AND id=$2 RETURNING `+serviceAccountColumns, ParseKey[Organization](org), ParseKey[ServiceAccount](id), client, status))
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", "serviceAccount.client."+action, result, map[string]any{"clientId": before.ClientID, "clientStatus": before.ClientStatus, "revision": before.Revision})
	})
	return result, err
}
