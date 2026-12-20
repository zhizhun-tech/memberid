package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type ServiceAccount struct {
	ID                string `json:"id"`
	OrganizationID    string `json:"organizationId"`
	DisplayName       string `json:"displayName"`
	Status            string `json:"status"`
	Revision          int64  `json:"revision"`
	LifecycleRevision int64  `json:"lifecycleRevision"`
	ClientID          string `json:"clientId,omitempty"`
	ClientStatus      string `json:"clientStatus,omitempty"`
	ClientRevision    int64  `json:"clientRevision,omitempty"`
}

// ServiceClient identifies the account's non-interactive OAuth registration.
// It has no redirect, sign-in or management client configuration.
type ServiceClient struct{}

const serviceAccountColumns = "id,organization_id,display_name,status,revision,lifecycle_revision,client_id,client_status,client_revision"

func readServiceAccount(row pgx.Row) (ServiceAccount, error) {
	var a ServiceAccount
	err := row.Scan(ScanKey[ServiceAccount](&a.ID), ScanKey[Organization](&a.OrganizationID), &a.DisplayName, &a.Status, &a.Revision, &a.LifecycleRevision,
		ScanOptionalKey[ServiceClient](&a.ClientID), &a.ClientStatus, &a.ClientRevision)
	return a, storageError(err)
}

func (s *ManagementService) ServiceAccounts(ctx context.Context, p Principal, org, after string, limit int) (Page[ServiceAccount], error) {
	page := Page[ServiceAccount]{Items: []ServiceAccount{}}
	cursor, ok := directoryCursor[ServiceAccount](after, limit)
	if !ok {
		return page, ErrInvalid
	}
	if err := s.store.authorizeManagementRead(ctx, p, serviceAccountsResource.require(actionList, org)); err != nil {
		return page, err
	}
	owner := ParseKey[Organization](org)
	if _, err := s.store.Organization(ctx, owner); err != nil {
		return page, err
	}
	rows, err := s.store.pool.Query(ctx, `SELECT `+serviceAccountColumns+` FROM service_accounts
 WHERE organization_id=$1 AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3`, owner, cursor, limit+1)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(page.Items) == limit {
			page.NextAfter = page.Items[limit-1].ID
			break
		}
		a, err := readServiceAccount(rows)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, a)
	}
	return page, rows.Err()
}

func (s *ManagementService) ServiceAccount(ctx context.Context, p Principal, org, id string) (ServiceAccount, error) {
	if err := s.store.authorizeManagementRead(ctx, p, serviceAccountResource.require(actionGet, org, id)); err != nil {
		return ServiceAccount{}, err
	}
	return readServiceAccount(s.store.pool.QueryRow(ctx, "SELECT "+serviceAccountColumns+" FROM service_accounts WHERE organization_id=$1 AND id=$2", ParseKey[Organization](org), ParseKey[ServiceAccount](id)))
}

// Check current human authority inside the same transaction as the change and audit event.
func lockServiceAccountChange(ctx context.Context, tx pgx.Tx, p Principal, org, id, action string) error {
	if p.kind != memberPrincipal {
		return ErrForbidden
	}
	if err := managementLock(ctx, tx); err != nil {
		return err
	}
	requirement := serviceAccountResource.require(action, org, id)
	if action == actionCreate {
		requirement = serviceAccountsResource.require(action, org)
	}
	return authorizeAll(ctx, tx, p, requirement)
}

func (s *ManagementService) CreateServiceAccount(ctx context.Context, p Principal, org, name, creationKey string) (ServiceAccount, error) {
	var result ServiceAccount
	key := ParseRuntimeUUID(creationKey)
	if !key.Valid || !validText(name, 128) {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := lockServiceAccountChange(ctx, tx, p, org, "", actionCreate); err != nil {
			return err
		}
		owner := ParseKey[Organization](org)
		id, err := newResourceKey[ServiceAccount]()
		if err != nil {
			return err
		}
		result, err = readServiceAccount(tx.QueryRow(ctx, `INSERT INTO service_accounts(id,organization_id,display_name,creation_key,initial_name)
 SELECT $1,id,$3,$4,$3 FROM organizations WHERE id=$2 AND status='enabled'
 ON CONFLICT (organization_id,creation_key) DO NOTHING RETURNING `+serviceAccountColumns, id, owner, name, key))
		if errors.Is(err, ErrNotFound) {
			// A retry reads the current state, even after rename or retirement.
			result, err = readServiceAccount(tx.QueryRow(ctx, `SELECT `+serviceAccountColumns+` FROM service_accounts
 WHERE organization_id=$1 AND creation_key=$2 AND initial_name=$3`, owner, key, name))
			if errors.Is(err, ErrNotFound) {
				return ErrConflict
			}
			return err
		}
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", "serviceAccount.create", result, nil)
	})
	return result, err
}

type ServiceAccountChange struct {
	ExpectedImpact   *string `json:"expectedImpact"`
	ExpectedRevision int64   `json:"expectedRevision"`
	DisplayName      *string `json:"displayName"`
	Status           *string `json:"status"`
	ClientAction     *string `json:"clientAction"`
}

func (s *ManagementService) UpdateServiceAccount(ctx context.Context, p Principal, org, id string, change ServiceAccountChange) (ServiceAccount, error) {
	var result ServiceAccount
	if change.ExpectedRevision < 1 {
		return result, ErrInvalid
	}
	if change.ClientAction != nil {
		if change.DisplayName != nil || change.Status != nil {
			return result, ErrInvalid
		}
		return s.changeServiceClient(ctx, p, org, id, change.ExpectedRevision, *change.ClientAction, change.ExpectedImpact)
	}
	if (change.DisplayName == nil) == (change.Status == nil) {
		return result, ErrInvalid
	}
	action := actionUpdate
	if change.Status != nil {
		action = actionStatusUpdate
		switch *change.Status {
		case "active", "suspended", "retired":
		default:
			return result, ErrInvalid
		}
	} else if !validText(*change.DisplayName, 128) {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		before, err := lockAccountRevision(ctx, tx, p, org, id, action, change.ExpectedRevision)
		if err != nil {
			return err
		}
		if err := checkServiceImpact(ctx, tx, org, id, change.ExpectedImpact); err != nil {
			return err
		}
		owner, key := ParseKey[Organization](org), ParseKey[ServiceAccount](id)
		name, status := before.DisplayName, before.Status
		if change.Status != nil {
			status = *change.Status
		} else {
			name = *change.DisplayName
		}
		if before.Status == status && before.DisplayName == name {
			result = before
			return nil
		}
		if status == "retired" && before.ClientID != "" && before.ClientStatus != "retired" {
			if err := retireServiceClient(ctx, tx, before.ClientID); err != nil {
				return err
			}
		}
		result, err = readServiceAccount(tx.QueryRow(ctx, `UPDATE service_accounts SET display_name=$3,status=$4,revision=revision+1,
 client_status=CASE WHEN $4='retired' AND client_id IS NOT NULL THEN 'retired' ELSE client_status END,
 client_revision=CASE WHEN $4='retired' AND client_status IN ('active','disabled') THEN client_revision+1 ELSE client_revision END,
 lifecycle_revision=CASE WHEN status<>$4 THEN lifecycle_revision+1 ELSE lifecycle_revision END
 WHERE organization_id=$1 AND id=$2 RETURNING `+serviceAccountColumns, owner, key, name, status))
		if err != nil {
			return err
		}
		if status == "retired" {
			if _, err := tx.Exec(ctx, "UPDATE service_trust_bindings SET trusted=false,revision=revision+1 WHERE account_id=$1 AND trusted", key); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE resource_ids SET retired=true WHERE id=$1 AND kind='serviceAccount'", key); err != nil {
				return err
			}
		}
		return managementEvent(ctx, tx, p, org, "", "serviceAccount."+action, result, map[string]any{"displayName": before.DisplayName, "status": before.Status, "revision": before.Revision})
	})
	return result, err
}
