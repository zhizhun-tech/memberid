package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

// ClientIDs always contains the entire reviewed list. On submission only
// the clients named in ExpectedReviews are selected.
type ServiceGrantBatchInput struct {
	ConsumerID      string            `json:"consumerId"`
	Authority       string            `json:"authority"`
	Scopes          []string          `json:"scopes"`
	ClientIDs       []string          `json:"clientIds"`
	ExpectedReviews map[string]string `json:"expectedReviews,omitempty"`
}

type ServiceGrantBatchRow struct {
	ClientID string              `json:"clientId"`
	Status   string              `json:"status"`
	Grant    *ServiceGrantReview `json:"grant,omitempty"`
	Proposed []string            `json:"proposed,omitempty"`
	Review   string              `json:"review,omitempty"`
}

type ServiceGrantBatchResult struct {
	BatchID        string                 `json:"batchId,omitempty"`
	OrganizationID string                 `json:"organizationId"`
	ResourceID     string                 `json:"resourceId"`
	ConsumerID     string                 `json:"consumerId"`
	Authority      string                 `json:"authority"`
	Scopes         []string               `json:"scopes"`
	Rows           []ServiceGrantBatchRow `json:"rows"`
}

func (in ServiceGrantBatchInput) valid(submit bool) bool {
	if !ParseKey[Organization](in.ConsumerID).Valid() || len(in.ClientIDs) == 0 || len(in.ClientIDs) > 100 ||
		len(in.Scopes) == 0 || len(in.Scopes) > 64 || !slices.Contains([]string{"resource", "client", "consumer", "subject"}, in.Authority) ||
		submit != (in.ExpectedReviews != nil) || submit && len(in.ExpectedReviews) == 0 {
		return false
	}
	for i, scope := range in.Scopes {
		if !apiScopeName.MatchString(scope) || slices.Contains(in.Scopes[:i], scope) {
			return false
		}
	}
	for i, client := range in.ClientIDs {
		if !ParseKey[ServiceClient](client).Valid() || slices.Contains(in.ClientIDs[:i], client) {
			return false
		}
	}
	for client, review := range in.ExpectedReviews {
		if review == "" || !slices.Contains(in.ClientIDs, client) {
			return false
		}
	}
	return true
}

// Resolve only completed installations with the same current direct client.
// Never return this private mapping to a foreign API owner.
func enrolledAccounts(ctx context.Context, tx pgx.Tx, in ServiceGrantBatchInput) (map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT a.client_id,a.id FROM service_accounts a
 JOIN service_enrollments e ON e.organization_id=a.organization_id AND e.account_id=a.id
 JOIN service_keys k ON k.id=e.key_id AND k.client_id=a.client_id
 WHERE a.organization_id=$1 AND a.client_id=ANY($2::uuid[]) AND e.status='activated'
 AND a.status='active' AND a.client_status='active'`, ParseKey[Organization](in.ConsumerID), ParseKeys[ServiceClient](in.ClientIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	accounts := make(map[string]string)
	for rows.Next() {
		var client, account string
		if err := rows.Scan(ScanKey[ServiceClient](&client), ScanKey[ServiceAccount](&account)); err != nil {
			return nil, err
		}
		accounts[client] = account
	}
	return accounts, rows.Err()
}

// A batch can only add the requested permissions. An existing grant on
// another path must never be expanded by a direct installation review.
func (in ServiceGrantBatchInput) reviewInstallation(ctx context.Context, tx pgx.Tx, org, resource, client, account, list string) (ServiceGrantBatchRow, ServiceGrantDecision, error) {
	row := ServiceGrantBatchRow{ClientID: client, Status: "unavailable"}
	var decision ServiceGrantDecision
	if account == "" {
		return row, decision, nil
	}
	recipient := client
	if in.Authority == "subject" {
		recipient = account
	}
	r, err := readServiceGrant(ctx, tx, org, recipient, resource)
	if errors.Is(err, ErrNotFound) {
		return row, decision, nil
	}
	if err != nil {
		return row, decision, err
	}
	if in.Authority == "subject" && (len(r.Paths) != 1 || r.Paths[0].ClientID != client || !r.Paths[0].Available) {
		row.Status = "individual"
		return row, decision, nil
	}
	i := slices.IndexFunc(r.Decisions, func(d ServiceGrantDecision) bool { return d.Authority == in.Authority })
	if i < 0 {
		return row, decision, nil
	}
	decision = r.Decisions[i]
	row.Grant = &r
	next := slices.Clone(decision.Scopes)
	for _, scope := range in.Scopes {
		if !slices.Contains(decision.Allowed, scope) {
			return row, decision, nil
		}
		if !slices.Contains(next, scope) {
			next = append(next, scope)
		}
	}
	slices.Sort(next)
	row.Proposed = next
	if slices.Equal(next, decision.Scopes) {
		row.Status = "unchanged"
		return row, decision, nil
	}
	row.Status = "ready"
	row.Review = reviewKey("installation grant", list, client, r.Review)
	return row, decision, nil
}

func (s *ManagementService) ServiceGrantBatch(ctx context.Context, p Principal, org, resource, batchID string, in ServiceGrantBatchInput) (ServiceGrantBatchResult, error) {
	result := ServiceGrantBatchResult{BatchID: batchID, OrganizationID: org, ResourceID: resource, ConsumerID: in.ConsumerID, Authority: in.Authority, Scopes: in.Scopes}
	if p.kind != memberPrincipal || in.Authority != "resource" && org != in.ConsumerID || slices.Contains(in.ClientIDs, p.clientID.String()) {
		return result, ErrForbidden
	}
	submit := batchID != ""
	if !in.valid(submit) || submit && !ParseRuntimeUUID(batchID).Valid {
		return result, ErrInvalid
	}
	action := actionGet
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	if submit {
		action = actionUpdate
		opts = pgx.TxOptions{}
	}
	err := pgx.BeginTxFunc(ctx, s.store.pool, opts, func(tx pgx.Tx) error {
		if submit {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
		}
		accounts, err := enrolledAccounts(ctx, tx, in)
		if err != nil {
			return err
		}
		requirements := make([]authorization.Requirement, 0, len(in.ClientIDs))
		for _, client := range in.ClientIDs {
			recipient := client
			if in.Authority == "subject" && accounts[client] != "" {
				recipient = accounts[client]
			}
			requirements = append(requirements, serviceGrantResource.require(action, org, recipient, resource))
		}
		if err := authorizeAll(ctx, tx, p, requirements...); err != nil {
			return err
		}
		if submit {
			var used bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM management_events WHERE organization_uuid=$1
 AND action='serviceGrantBatch' AND changes->>'batchId'=$2)`, ParseKey[Organization](org), batchID).Scan(&used); err != nil {
				return err
			}
			if used {
				return ErrConflict
			}
		}
		list := reviewKey("installation list", p.memberID.String(), org, in.ConsumerID, resource, in.Authority, in.Scopes, in.ClientIDs)
		for _, client := range in.ClientIDs {
			expected := in.ExpectedReviews[client]
			if submit && expected == "" {
				result.Rows = append(result.Rows, ServiceGrantBatchRow{ClientID: client, Status: "excluded"})
				continue
			}
			row, decision, err := in.reviewInstallation(ctx, tx, org, resource, client, accounts[client], list)
			if err != nil {
				return err
			}
			if submit {
				status := "changed"
				if expected == row.Review {
					if _, err := commitServiceGrant(ctx, tx, p, *row.Grant, decision, row.Proposed, batchID); err != nil {
						return err
					}
					status = "approved"
				}
				row = ServiceGrantBatchRow{ClientID: client, Status: status}
			}
			result.Rows = append(result.Rows, row)
		}
		if !submit {
			return nil
		}
		return managementEvent(ctx, tx, p, org, "", "serviceGrantBatch", result, nil)
	})
	return result, err
}

// A receipt reports the outcome at commit time. Never use it to authorize access.
func (s *ManagementService) ServiceGrantBatchReceipt(ctx context.Context, p Principal, org, resource, batchID string) (ServiceGrantBatchResult, error) {
	var receipt ServiceGrantBatchResult
	if p.kind != memberPrincipal {
		return receipt, ErrForbidden
	}
	if !ParseRuntimeUUID(batchID).Valid {
		return receipt, ErrInvalid
	}
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, p, serviceGrantResource.require(actionGet, org, batchID, resource)); err != nil {
			return err
		}
		return storageError(tx.QueryRow(ctx, `SELECT changes FROM management_events WHERE organization_uuid=$1
 AND action='serviceGrantBatch' AND changes->>'batchId'=$2 AND changes->>'resourceId'=$3 AND actor=$4`,
			ParseKey[Organization](org), batchID, resource, p.memberID.String()).Scan(&receipt))
	})
	return receipt, err
}
