package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type DirectoryMigrationCounts struct {
	SourceVersion int                       `json:"sourceVersion"`
	PairCount     int                       `json:"pairCount"`
	PendingPairs  int                       `json:"pendingPairs"`
	Counts        map[string]map[string]int `json:"counts"`
}

func (d DirectoryDisposition) review() bool {
	return d.Status == "pendingReview" || d.Status == "invalid"
}

func (d DirectoryDisposition) keep() bool {
	return d.Status == "retained" || d.Status == "inactive" && (d.Reason == "clientDisabled" || d.Reason == "organizationDisabled")
}

func (p DirectoryPreflightPair) NeedsReview() bool {
	return p.MemberRead.review() || p.GroupDirectoryRead.review() || p.EnrollmentRead.review()
}

// Read the original columns under the same write-excluding locks as the
// recovery snapshot. The installation in that backup fixes the audience.
func inspectDirectoryUpgrade(ctx context.Context, tx pgx.Tx, version int, prepared UpgradePreparation) (DirectoryPreflight, error) {
	if prepared.Issuer == "" {
		return DirectoryPreflight{}, errors.New("directory upgrade requires the backed-up issuer")
	}
	report, err := directoryInventory(ctx, tx, version, prepared.Issuer+SCIMResourcePath)
	if err != nil {
		return DirectoryPreflight{}, err
	}
	if report.APIReserved || report.EvidenceReserved {
		return DirectoryPreflight{}, errors.New("SCIM audience already reserved, resolve the installation-wide conflict before upgrading")
	}
	if prepared.ReviewDirectory != nil {
		if err := prepared.ReviewDirectory(report); err != nil {
			return DirectoryPreflight{}, err
		}
	}
	return report, nil
}

// Copy only the live inventory. There is no enrollment, activation, policy,
// or token issuance in this step. Old stale revisions must stay stale when
// directory generations become independent of administrator changes.
func migrateDirectory(ctx context.Context, tx pgx.Tx, report DirectoryPreflight) (*DirectoryMigrationCounts, error) {
	counts := &DirectoryMigrationCounts{SourceVersion: report.SchemaVersion, PairCount: report.PairCount, Counts: report.Counts}
	n, err := tx.CopyFrom(ctx, pgx.Identifier{"directory_grant_migrations"},
		[]string{"organization_id", "client_id", "source_version", "snapshot", "pending_review"},
		pgx.CopyFromSlice(len(report.Pairs), func(i int) ([]any, error) {
			p := report.Pairs[i]
			if p.NeedsReview() {
				counts.PendingPairs++
			}
			return []any{keyOf[Organization](p.OrganizationID), keyOf[OIDCApplication](p.ClientID), report.SchemaVersion, p, p.NeedsReview()}, nil
		}))
	if err != nil {
		return nil, err
	}
	if n != int64(report.PairCount) {
		return nil, errors.New("incomplete directory migration inventory")
	}

	// Keep configured choices for temporarily disabled installations.
	// Their earlier tokens cannot be used after reactivation.
	_, err = tx.Exec(ctx, `
 WITH source AS (
   SELECT i.id,
     CASE WHEN o.status='enabled' AND c.enabled AND (c.published OR c.owner_organization_id=o.id)
          THEN i.revision ELSE i.revision+1 END AS floor,
     coalesce(m.snapshot->'memberRead'->>'reason' IN ('organizationDisabled','clientDisabled')
       OR m.snapshot->'memberRead'->>'status'='retained',false) AS members,
     m.snapshot->'groupDirectoryRead'->>'status' IN ('pendingReview','invalid') AS remove_groups,
     m.snapshot->'enrollmentRead'->>'status' IN ('pendingReview','invalid') AS remove_enrollments,
     m.pending_review
   FROM management_application_identities i JOIN organizations o ON o.id=i.organization_id
   JOIN oidc_clients c ON c.client_id=i.client_id
   LEFT JOIN directory_grant_migrations m ON m.organization_id=i.organization_id AND m.client_id=i.client_id
 )
 UPDATE management_application_identities i SET revision=s.floor,token_floor=s.floor,
   member_lookup_grant=CASE WHEN s.members THEN gen_random_uuid() END,
   member_enumeration_grant=CASE WHEN s.members THEN gen_random_uuid() END,
   group_directory_read_grant=CASE WHEN NOT s.remove_groups THEN i.group_directory_read_grant END,
   enrollment_read_grant=CASE WHEN NOT s.remove_enrollments THEN i.enrollment_read_grant END,
   directory_revision=CASE WHEN s.members OR s.pending_review OR i.group_directory_read_grant IS NOT NULL
       OR i.enrollment_read_grant IS NOT NULL THEN 1 ELSE 0 END
 FROM source s WHERE s.id=i.id;

 UPDATE management_application_tokens t SET
   member_lookup_grant=i.member_lookup_grant,member_enumeration_grant=i.member_enumeration_grant
 FROM management_application_identities i WHERE t.identity_id=i.id AND t.identity_revision=i.revision
   AND i.member_enumeration_grant IS NOT NULL AND t.expires_at>clock_timestamp();

 -- Historical selections need an ongoing relationship too. Do not clear
 -- a valid sign-in selection just because the client has no directory grant.
 DELETE FROM oidc_group_visibility v USING directory_grant_migrations m
 WHERE v.organization_id=m.organization_id AND v.client_id=m.client_id
 AND m.snapshot->>'ownerOrganizationId'<>v.organization_id::text
 AND (m.snapshot->>'published'='false' OR m.snapshot->>'explicitEnrollment'='false'
      OR m.snapshot->>'withdrawn'='true');
 `)
	if err != nil {
		return nil, err
	}

	// Compare every disposition to the written rows before committing the upgrade.
	rows, err := tx.Query(ctx, `SELECT m.organization_id::text,m.client_id::text,m.pending_review,
 i.member_lookup_grant IS NOT NULL,i.member_enumeration_grant IS NOT NULL,
 i.group_directory_read_grant IS NOT NULL,i.enrollment_read_grant IS NOT NULL
 FROM directory_grant_migrations m LEFT JOIN management_application_identities i USING (organization_id,client_id)
 ORDER BY m.organization_id,m.client_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var org, client string
		var pending, lookup, read, groups, enrollments bool
		if err := rows.Scan(&org, &client, &pending, &lookup, &read, &groups, &enrollments); err != nil {
			return nil, err
		}
		if seen >= len(report.Pairs) {
			return nil, errors.New("unexpected directory migration pair")
		}
		p := report.Pairs[seen]
		if p.OrganizationID != org || p.ClientID != client || p.NeedsReview() != pending || lookup != read || read != p.MemberRead.keep() ||
			groups != p.GroupDirectoryRead.keep() || enrollments != p.EnrollmentRead.keep() {
			return nil, fmt.Errorf("directory migration outcome mismatch at pair %d", seen+1)
		}
		seen++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if seen != counts.PairCount {
		return nil, errors.New("incomplete directory migration results")
	}
	return counts, nil
}
