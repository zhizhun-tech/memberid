package identity

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// MemberWorkProfile is local directory data. None of its fields identifies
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

func (s *ManagementService) MemberWorkProfile(ctx context.Context, p Principal, org, member string) (MemberWorkProfile, error) {
	if err := s.store.authorizeManagementRead(ctx, p, memberWorkProfileResource.require(actionGet, org, member)); err != nil {
		return MemberWorkProfile{}, err
	}
	return readWorkProfile(ctx, s.store.pool, org, member)
}

func (s *ManagementService) PutMemberWorkProfile(ctx context.Context, p Principal, org, member string, next MemberWorkProfile) (MemberWorkProfile, error) {
	var result MemberWorkProfile
	if !p.management() {
		return result, ErrForbidden
	}
	if next.Revision < 0 || !ValidID(org, OrganizationKind) || !ValidID(member, MemberKind) {
		return result, ErrInvalid
	}
	for _, value := range []string{next.EmployeeID, next.Department, next.JobTitle} {
		if value != "" && (!validText(value, 256) || strings.TrimSpace(value) != value) {
			return result, ErrInvalid
		}
	}
	var hire *time.Time
	if next.EmployeeHireDate != "" {
		parsed, err := time.Parse(time.RFC3339Nano, next.EmployeeHireDate)
		if err != nil || parsed.UTC().Year() < 1 || parsed.UTC().Year() > 9999 {
			return result, ErrInvalid
		}
		at := parsed.UTC().Truncate(time.Microsecond)
		next.EmployeeHireDate = at.Format(time.RFC3339Nano)
		hire = &at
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
		if old == next {
			result = old
			return nil
		}
		next.Revision++
		if _, err := tx.Exec(ctx, `INSERT INTO member_work_profiles(member_id,organization_id,employee_id,department,job_title,employee_hire_date,revision)
 VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(member_id) DO UPDATE SET employee_id=excluded.employee_id,department=excluded.department,
 job_title=excluded.job_title,employee_hire_date=excluded.employee_hire_date,revision=excluded.revision`, keyOf[Member](member), keyOf[Organization](org), next.EmployeeID, next.Department, next.JobTitle, hire, next.Revision); err != nil {
			return err
		}
		result = next
		changed := []string{}
		for _, field := range []struct{ key, from, to string }{
			{"employeeId", old.EmployeeID, next.EmployeeID}, {"department", old.Department, next.Department},
			{"jobTitle", old.JobTitle, next.JobTitle}, {"employeeHireDate", old.EmployeeHireDate, next.EmployeeHireDate},
		} {
			if field.from != field.to {
				changed = append(changed, field.key)
			}
		}
		return managementEvent(ctx, tx, p, org, member, "member.workProfile.update", map[string]any{"revision": next.Revision, "fields": changed}, map[string]any{"revision": old.Revision})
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
