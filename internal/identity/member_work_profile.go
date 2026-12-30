package identity

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

// MemberWorkProfile contains directory data. None of its fields identifies
// a Member, establishes employment eligibility or selects an account.
type MemberWorkProfile struct {
	EmployeeID       string `json:"employeeId"`
	Department       string `json:"department"`
	JobTitle         string `json:"jobTitle"`
	EmployeeHireDate string `json:"employeeHireDate"`
	Revision         int64  `json:"revision"`
}

func readWorkProfile(ctx context.Context, db queryer, org, member string) (MemberWorkProfile, error) {
	var p MemberWorkProfile
	var hire *time.Time
	err := db.QueryRow(ctx, `SELECT coalesce(w.employee_id,''),coalesce(w.department,''),coalesce(w.job_title,''),
 w.employee_hire_date,coalesce(w.revision,0)
 FROM members m LEFT JOIN member_work_profiles w ON w.member_id=m.id AND w.organization_id=m.organization_id
 WHERE m.organization_id=$1 AND m.id=$2`, keyOf[Organization](org), keyOf[Member](member)).Scan(&p.EmployeeID, &p.Department, &p.JobTitle, &hire, &p.Revision)
	if hire != nil {
		p.EmployeeHireDate = hire.UTC().Format(time.RFC3339Nano)
	}
	return p, storageError(err)
}

type WorkProfileDetails struct {
	MemberWorkProfile
	Sync map[string]FieldSync `json:"sync,omitempty"`
}

func workSync(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, org, member string) (map[string]FieldSync, error) {
	rows, err := db.Query(ctx, `SELECT p.provider_id::text,k.field,coalesce(c.status,'pending')
 FROM members m JOIN member_auth_factor_bindings b ON b.id=m.authority_binding_id AND b.status='active' AND b.member_id=m.id
 JOIN directory_profile_mappings p ON p.provider_id=b.provider_id
 CROSS JOIN LATERAL unnest(p.work_fields) k(field)
 LEFT JOIN directory_profile_checks c ON c.binding_id=b.id AND c.field=k.field AND c.mapping_revision=p.revision
 WHERE m.organization_id=$1 AND m.id=$2 AND m.authority_kind='external'`, org, member)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sync := make(map[string]FieldSync)
	for rows.Next() {
		var field FieldSync
		if err := rows.Scan(&field.ProviderID, &field.SourceField, &field.Status); err != nil {
			return nil, err
		}
		sync[field.SourceField] = field
	}
	return sync, rows.Err()
}

func (s *ManagementService) MemberWorkProfile(ctx context.Context, p Principal, org, member string) (WorkProfileDetails, error) {
	if err := s.store.authorizeManagementRead(ctx, p, memberWorkProfileResource.require(actionGet, org, member)); err != nil {
		return WorkProfileDetails{}, err
	}
	profile, err := readWorkProfile(ctx, s.store.pool, org, member)
	if err != nil {
		return WorkProfileDetails{}, err
	}
	sync, err := workSync(ctx, s.store.pool, org, member)
	return WorkProfileDetails{profile, sync}, err
}

func normalizeWork(next *MemberWorkProfile) (*time.Time, error) {
	for _, value := range []string{next.EmployeeID, next.Department, next.JobTitle} {
		if value != "" && (!validText(value, 256) || strings.TrimSpace(value) != value) {
			return nil, ErrInvalid
		}
	}
	var hire *time.Time
	if next.EmployeeHireDate != "" {
		parsed, err := time.Parse(time.RFC3339Nano, next.EmployeeHireDate)
		if err != nil || parsed.UTC().Year() < 1 || parsed.UTC().Year() > 9999 {
			return nil, ErrInvalid
		}
		at := parsed.UTC().Truncate(time.Microsecond)
		next.EmployeeHireDate = at.Format(time.RFC3339Nano)
		hire = &at
	}

	return hire, nil
}

func changedWork(old, next MemberWorkProfile) []string {
	changed := []string{}
	for _, field := range []struct{ key, from, to string }{
		{"employeeId", old.EmployeeID, next.EmployeeID}, {"department", old.Department, next.Department},
		{"jobTitle", old.JobTitle, next.JobTitle}, {"employeeHireDate", old.EmployeeHireDate, next.EmployeeHireDate},
	} {
		if field.from != field.to {
			changed = append(changed, field.key)
		}
	}

	return changed
}

func saveWork(ctx context.Context, tx pgx.Tx, org, member string, old, next MemberWorkProfile, p *Principal) (MemberWorkProfile, error) {
	changed := changedWork(old, next)
	if len(changed) == 0 {
		return old, nil
	}
	hire, err := normalizeWork(&next)
	if err != nil {
		return old, err
	}
	next.Revision++
	if _, err := tx.Exec(ctx, `INSERT INTO member_work_profiles(member_id,organization_id,employee_id,department,job_title,employee_hire_date,revision)
 VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(member_id) DO UPDATE SET employee_id=excluded.employee_id,department=excluded.department,
 job_title=excluded.job_title,employee_hire_date=excluded.employee_hire_date,revision=excluded.revision`, keyOf[Member](member), keyOf[Organization](org), next.EmployeeID, next.Department, next.JobTitle, hire, next.Revision); err != nil {
		return old, err
	}

	changes := map[string]any{"revision": next.Revision, "fields": changed}
	previous := map[string]any{"revision": old.Revision}
	if p == nil {
		err = recordManagementEvent(ctx, tx, managementEventActor{id: "directory"}, org, member, "member.workProfile.update", changes, previous)
	} else {
		err = managementEvent(ctx, tx, *p, org, member, "member.workProfile.update", changes, previous)
	}
	return next, err
}

func (s *ManagementService) PutMemberWorkProfile(ctx context.Context, p Principal, org, member string, next MemberWorkProfile) (MemberWorkProfile, error) {
	var result MemberWorkProfile
	if !p.management() {
		return result, ErrForbidden
	}
	if next.Revision < 0 || !ValidID(org, OrganizationKind) || !ValidID(member, MemberKind) {
		return result, ErrInvalid
	}
	if _, err := normalizeWork(&next); err != nil {
		return result, err
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, memberWorkProfileResource.require(actionUpdate, org, member)); err != nil {
			return err
		}
		if err := lockProfileMember(ctx, tx, org, member); err != nil {
			return err
		}
		old, err := readWorkProfile(ctx, tx, org, member)
		if err != nil {
			return err
		}
		if old.Revision != next.Revision {
			return ErrConflict
		}
		sync, err := workSync(ctx, tx, org, member)
		if err != nil {
			return err
		}
		for _, key := range changedWork(old, next) {
			if _, mapped := sync[key]; mapped {
				return ErrConflict
			}
		}
		result, err = saveWork(ctx, tx, org, member, old, next, &p)
		return err
	})
	if err != nil {
		return MemberWorkProfile{}, err
	}
	return result, nil
}

// Serialize a first assignment and later edits with signed issuance.
func lockProfileMember(ctx context.Context, tx pgx.Tx, org, member string) error {
	var id string
	return storageError(tx.QueryRow(ctx, "SELECT id FROM members WHERE organization_id=$1 AND id=$2 FOR UPDATE", keyOf[Organization](org), keyOf[Member](member)).Scan(ScanKey[Member](&id)))
}

func applyDirectoryWork(ctx context.Context, tx pgx.Tx, org, member, binding string, fields *directory.Fields) error {
	old, err := readWorkProfile(ctx, tx, org, member)
	if err != nil {
		return err
	}
	next := old
	for _, key := range fields.WorkFields {
		candidate := next
		var value *string
		var target *string
		switch key {
		case "employeeId":
			value, target = fields.EmployeeID, &candidate.EmployeeID
		case "department":
			value, target = fields.Department, &candidate.Department
		case "jobTitle":
			value, target = fields.JobTitle, &candidate.JobTitle
		case "employeeHireDate":
			value, target = fields.HireDate, &candidate.EmployeeHireDate
		}
		status := "unavailable"
		if value != nil && target != nil {
			*target = *value
			status = "synced"
			if _, err := normalizeWork(&candidate); err != nil {
				status = "invalid"
			}
		}
		applied, err := recordProfileCheck(ctx, tx, binding, key, status, fields)
		if err != nil {
			return err
		}
		if applied && status == "synced" {
			next = candidate
		}
	}
	_, err = saveWork(ctx, tx, org, member, old, next, nil)
	return err
}
