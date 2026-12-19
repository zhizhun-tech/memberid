package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

const SCIMResourcePath = "/scim/v2"

type DirectoryPreflight struct {
	SchemaVersion    int                       `json:"schemaVersion"`
	SCIMResource     string                    `json:"scimResource"`
	APIReserved      bool                      `json:"apiReserved"`
	EvidenceReserved bool                      `json:"evidenceReserved"`
	PairCount        int                       `json:"pairCount"`
	Counts           map[string]map[string]int `json:"counts"`
	Pairs            []DirectoryPreflightPair  `json:"pairs"`
}

type DirectoryPreflightPair struct {
	OrganizationID         string               `json:"organizationId"`
	ClientID               string               `json:"clientId"`
	OwnerOrganizationID    string               `json:"ownerOrganizationId"`
	OrganizationEnabled    bool                 `json:"organizationEnabled"`
	ClientEnabled          bool                 `json:"clientEnabled"`
	Published              bool                 `json:"published"`
	EligibleProfile        bool                 `json:"eligibleProfile"`
	ExplicitEnrollment     bool                 `json:"explicitEnrollment"`
	Withdrawn              bool                 `json:"withdrawn"`
	ExternalSignInDefault  bool                 `json:"externalSignInDefault"`
	SignInPolicy           string               `json:"signInPolicy"`
	PolicyAllowsSignIn     bool                 `json:"policyAllowsSignIn"`
	GroupSelectionRevision int64                `json:"groupSelectionRevision"`
	SelectedGroupCount     int                  `json:"selectedGroupCount"`
	MemberRead             DirectoryDisposition `json:"memberRead"`
	GroupDirectoryRead     DirectoryDisposition `json:"groupDirectoryRead"`
	EnrollmentRead         DirectoryDisposition `json:"enrollmentRead"`
}

type DirectoryDisposition struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// Check the relationship before temporary availability. Disabling an
// unenrolled client cannot turn its residual read into a valid grant.
func (p DirectoryPreflightPair) classify(granted, ownerOnly bool) DirectoryDisposition {
	owner := p.OrganizationID == p.OwnerOrganizationID
	switch {
	case !granted:
		return DirectoryDisposition{"inactive", "notGranted"}
	case !p.EligibleProfile:
		return DirectoryDisposition{"invalid", "ineligibleProfile"}
	case ownerOnly && !owner:
		return DirectoryDisposition{"invalid", "ownerRequired"}
	case owner && (p.ExplicitEnrollment || p.Withdrawn) || p.Withdrawn && p.ExplicitEnrollment:
		return DirectoryDisposition{"invalid", "conflictingRelationship"}
	case p.Withdrawn:
		return DirectoryDisposition{"pendingReview", "withdrawn"}
	case !owner && !p.Published:
		return DirectoryDisposition{"pendingReview", "unpublished"}
	case !owner && !p.ExplicitEnrollment:
		return DirectoryDisposition{"pendingReview", "notEnrolled"}
	case !p.OrganizationEnabled:
		return DirectoryDisposition{"inactive", "organizationDisabled"}
	case !p.ClientEnabled:
		return DirectoryDisposition{"inactive", "clientDisabled"}
	default:
		return DirectoryDisposition{Status: "retained"}
	}
}

// InspectDirectory reads one consistent snapshot, including reservations that
// outlive the client policy or the availability of the API that created them.
func InspectDirectory(ctx context.Context, databaseURL, issuer string) (DirectoryPreflight, error) {
	var report DirectoryPreflight
	err := maintenanceSnapshot(ctx, databaseURL, func(tx pgx.Tx) error {
		plan, err := databasePlan(ctx, tx)
		if err != nil {
			return err
		}
		if !plan.Supported || plan.CurrentVersion < 52 {
			return errors.New("directory preflight requires a supported schema at or after the 52 checkpoint")
		}
		report, err = directoryInventory(ctx, tx, plan.CurrentVersion, issuer+SCIMResourcePath)
		return err
	})
	if err != nil {
		return DirectoryPreflight{}, err
	}
	return report, nil
}

// Recompute inside the upgrade transaction before translating any grant.
// No saved report is authoritative.
func directoryInventory(ctx context.Context, tx pgx.Tx, version int, resource string) (DirectoryPreflight, error) {
	report := DirectoryPreflight{
		SchemaVersion: version, SCIMResource: resource, Pairs: []DirectoryPreflightPair{},
		Counts: make(map[string]map[string]int),
	}
	for _, capability := range []string{"memberRead", "groupDirectoryRead", "enrollmentRead"} {
		report.Counts[capability] = map[string]int{"retained": 0, "inactive": 0, "pendingReview": 0, "invalid": 0}
	}
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM oauth_api_resources WHERE resource_uri=$1),
		EXISTS (SELECT FROM oauth_evidence_audiences WHERE uri=$1)
		OR EXISTS (SELECT FROM oidc_clients WHERE registration->>'evidenceAudience' COLLATE "C"=$1)`,
		resource).Scan(&report.APIReserved, &report.EvidenceReserved)
	// Schema 52 introduced reservations. Directory read first appeared in 54.
	if err != nil || version < 54 {
		return report, err
	}
	independentGrants := "false, false"
	if version >= 58 {
		independentGrants = "i.group_directory_read_grant IS NOT NULL, i.enrollment_read_grant IS NOT NULL"
	}
	// Include empty selections, revoked identities and withdrawals without a
	// grant. The policy view alone omits unpublished and unenrolled consumers.
	rows, err := tx.Query(ctx, `WITH pairs AS (
		SELECT organization_id,client_id FROM management_application_identities
		UNION SELECT organization_id,client_id FROM oidc_application_enablements
		UNION SELECT organization_id,client_id FROM oidc_group_visibility
		UNION SELECT organization_id,application_id FROM application_withdrawals WHERE resource_kind='oidcApplication'
	)
	SELECT o.id::text, c.client_id::text, c.owner_organization_id::text,
		o.status='enabled', c.enabled, c.published,
		o.id<>system_organization_id() AND NOT c.system
			AND c.registration @> '{"subjectKind":"member","clientCredentials":true}'
			AND NOT c.registration @> '{"managementAccess":true}'
			AND NOT c.registration @> '{"managementCli":true}'
			AND coalesce(c.registration->>'secret_sha256','') ~ '^[0-9a-fA-F]{64}$',
		e.client_id IS NOT NULL, w.application_id IS NOT NULL,
		o.oidc_external_allowed, coalesce(p.policy,'none'), coalesce(p.allowed,false),
		coalesce(v.revision,1),
		(SELECT count(*) FROM oidc_visible_groups g WHERE g.organization_id=o.id AND g.client_id=c.client_id),
		coalesce(i.member_directory_read,false), `+independentGrants+`
	FROM pairs a
	JOIN organizations o ON o.id=a.organization_id
	JOIN oidc_clients c ON c.client_id=a.client_id
	LEFT JOIN management_application_identities i ON i.organization_id=o.id AND i.client_id=c.client_id
	LEFT JOIN oidc_application_enablements e ON e.organization_id=o.id AND e.client_id=c.client_id
	LEFT JOIN application_withdrawals w ON w.organization_id=o.id AND w.application_id=c.client_id
	LEFT JOIN oidc_group_visibility v ON v.organization_id=o.id AND v.client_id=c.client_id
	LEFT JOIN oidc_organization_application_policies p ON p.organization_id=o.id AND p.client_id=c.client_id
		AND NOT (o.id=c.owner_organization_id AND e.client_id IS NOT NULL)
	ORDER BY o.id,c.client_id`)
	if err != nil {
		return report, err
	}
	defer rows.Close()
	for rows.Next() {
		var p DirectoryPreflightPair
		var members, groups, enrollments bool
		if err := rows.Scan(&p.OrganizationID, &p.ClientID, &p.OwnerOrganizationID,
			&p.OrganizationEnabled, &p.ClientEnabled, &p.Published, &p.EligibleProfile,
			&p.ExplicitEnrollment, &p.Withdrawn, &p.ExternalSignInDefault, &p.SignInPolicy, &p.PolicyAllowsSignIn,
			&p.GroupSelectionRevision, &p.SelectedGroupCount, &members, &groups, &enrollments); err != nil {
			return report, err
		}
		p.MemberRead = p.classify(members, false)
		p.GroupDirectoryRead = p.classify(groups, false)
		p.EnrollmentRead = p.classify(enrollments, true)
		report.Counts["memberRead"][p.MemberRead.Status]++
		report.Counts["groupDirectoryRead"][p.GroupDirectoryRead.Status]++
		report.Counts["enrollmentRead"][p.EnrollmentRead.Status]++
		report.Pairs = append(report.Pairs, p)
	}
	report.PairCount = len(report.Pairs)
	return report, rows.Err()
}
