package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

type DirectoryRights struct {
	MemberAccess       MemberAccess `json:"memberAccess"`
	GroupDirectoryRead bool         `json:"groupDirectoryRead"`
	EnrollmentRead     *bool        `json:"enrollmentRead,omitempty"`
}

type PendingDirectoryMigration struct {
	SourceVersion      int                  `json:"sourceVersion"`
	MemberRead         DirectoryDisposition `json:"memberRead"`
	GroupDirectoryRead DirectoryDisposition `json:"groupDirectoryRead"`
	EnrollmentRead     DirectoryDisposition `json:"enrollmentRead"`
	Decisions          []string             `json:"decisions"`
}

type DirectoryGrant struct {
	OrganizationID         string                     `json:"organizationId"`
	OrganizationName       string                     `json:"organizationName"`
	ClientID               string                     `json:"clientId"`
	DisplayName            string                     `json:"displayName"`
	OwnerOrganizationID    string                     `json:"ownerOrganizationId"`
	OwnerName              string                     `json:"ownerName"`
	PublisherDomain        string                     `json:"publisherDomain,omitempty"`
	Revision               int64                      `json:"revision"`
	Status                 string                     `json:"status"`
	Reason                 string                     `json:"reason,omitempty"`
	Relationship           string                     `json:"relationship"`
	Published              bool                       `json:"published"`
	ClientEnabled          bool                       `json:"clientEnabled"`
	OrganizationEnabled    bool                       `json:"organizationEnabled"`
	CredentialReady        bool                       `json:"credentialReady"`
	SignInPolicy           string                     `json:"signInPolicy"`
	PolicyAllowsSignIn     bool                       `json:"policyAllowsSignIn"`
	ActivationID           string                     `json:"activationId,omitempty"`
	SelectedGroupCount     int                        `json:"selectedGroupCount"`
	GroupSelectionRevision int64                      `json:"groupSelectionRevision"`
	Configured             DirectoryRights            `json:"configured"`
	Effective              DirectoryRights            `json:"effective"`
	Pending                *PendingDirectoryMigration `json:"pending,omitempty"`
}

type DirectoryGrantFilter struct {
	ClientID, Status, Permission string
}

func (s *ManagementService) authorizeDirectoryReview(ctx context.Context, db queryer, p Principal, org string) error {
	if !ValidID(org, OrganizationKind) {
		return ErrInvalid
	}
	if p.kind != memberPrincipal || org == s.store.systemOrganizationID {
		return ErrForbidden
	}
	return authorizeAll(ctx, db, p, roleAssignmentsResource.require(actionList, org),
		organizationOIDCClientsResource.require(actionList, org), groupsResource.require(actionList, org))
}

// Both views use the same snapshot. Join historical evidence only for pending
// decisions. In particular a revoked record is not an application inventory.
const directoryReviewQuery = `WITH settings AS (
 SELECT o.id AS org,o.display_name AS organization_name,c.client_id,c.display_name,
 owner.id AS owner_id,owner.display_name AS owner_name,
 coalesce(i.directory_revision,0) AS revision,
 c.published,c.enabled,o.status='enabled' AS org_enabled,` + directoryProfile + ` AS ready,
 coalesce(p.policy,'none') AS policy,coalesce(p.allowed,false) AS allowed,coalesce(p.activation_id::text,'') AS activation,
 coalesce(v.revision,1) AS selection_revision,
 coalesce(i.id::text,'') AS identity_id,i.member_lookup_grant IS NOT NULL AS lookup,
 i.member_enumeration_grant IS NOT NULL AS enumerate,i.group_directory_read_grant IS NOT NULL AS groups,
 i.enrollment_read_grant IS NOT NULL AS enrollments,
 ` + storedDirectoryGrants + ` AS configured,` + directoryUse + ` AS usable,
 coalesce(m.source_version,0) AS source_version,coalesce(m.snapshot,'{}'::jsonb) AS snapshot
 FROM organizations o JOIN oidc_clients c ON ($2::uuid IS NULL OR c.client_id=$2)
 JOIN organizations owner ON owner.id=c.owner_organization_id
 LEFT JOIN management_application_identities i ON i.organization_id=o.id AND i.client_id=c.client_id
 LEFT JOIN directory_grant_migrations m ON m.organization_id=o.id AND m.client_id=c.client_id AND m.pending_review
 LEFT JOIN oidc_group_visibility v ON v.organization_id=o.id AND v.client_id=c.client_id
 LEFT JOIN oidc_organization_application_policies p ON p.organization_id=o.id AND p.client_id=c.client_id
  AND NOT (o.id=c.owner_organization_id AND EXISTS (SELECT FROM oidc_application_enablements e
   WHERE e.organization_id=o.id AND e.client_id=c.client_id))
 WHERE o.id=$1 AND ($2 IS NOT NULL OR i.id IS NOT NULL)
), grants AS (
 SELECT settings.*, CASE WHEN source_version<>0 THEN 'pendingReview'
  WHEN configured AND org_enabled AND enabled AND usable THEN 'active'
  ELSE 'inactive' END AS status FROM settings
)
SELECT org,organization_name,client_id,display_name,owner_id,owner_name,
 coalesce((SELECT name FROM application_publishers WHERE application_id=a.client_id),''),revision,
 published,enabled,org_enabled,ready,policy,allowed,activation,selection_revision,
 identity_id,lookup,enumerate,groups,enrollments,usable,source_version,snapshot,status,
 (SELECT count(*) FROM oidc_visible_groups g WHERE g.organization_id=a.org AND g.client_id=a.client_id)
 FROM grants a `

type directoryRecord struct {
	DirectoryGrant
	identity ApplicationIdentity
	usable   bool
}

func (d *directoryRecord) rights(c directoryCapabilities) DirectoryRights {
	rights := DirectoryRights{MemberAccess: c.Members, GroupDirectoryRead: c.Groups}
	if d.Relationship == "owner" {
		rights.EnrollmentRead = &c.Enrollments
	}
	return rights
}

func scanDirectoryRecord(row pgx.Row) (directoryRecord, error) {
	var d directoryRecord
	var source int
	var snapshot DirectoryPreflightPair
	i := &d.identity
	err := row.Scan(ScanKey[Organization](&d.OrganizationID), &d.OrganizationName, ScanKey[OIDCApplication](&d.ClientID), &d.DisplayName,
		ScanKey[Organization](&d.OwnerOrganizationID), &d.OwnerName, &d.PublisherDomain, &d.Revision, &d.Published, &d.ClientEnabled, &d.OrganizationEnabled,
		&d.CredentialReady, &d.SignInPolicy, &d.PolicyAllowsSignIn, &d.ActivationID, &d.GroupSelectionRevision,
		&i.ID, &i.memberLookup, &i.MemberDirectoryRead, &i.GroupDirectoryRead, &i.EnrollmentRead, &d.usable, &source, &snapshot, &d.Status, &d.SelectedGroupCount)
	if err != nil {
		return directoryRecord{}, storageError(err)
	}
	i.OrganizationID, i.ClientID = d.OrganizationID, d.ClientID
	switch {
	case d.OwnerOrganizationID == d.OrganizationID:
		d.Relationship = "owner"
	case d.SignInPolicy != "none":
		d.Relationship = "consumer"
	default:
		d.Relationship = "none"
	}
	d.Configured = d.rights(i.capabilities())
	d.Effective = d.rights(directoryCapabilities{Members: MemberAccessNone})
	switch {
	case !d.OrganizationEnabled:
		d.Reason = "organizationDisabled"
	case !d.ClientEnabled:
		d.Reason = "clientDisabled"
	case !d.CredentialReady:
		d.Reason = "ineligibleProfile"
	case d.Relationship != "owner" && !d.Published:
		d.Reason = "unpublished"
	case !d.usable:
		d.Reason = "notEnrolled"
	default:
		d.Effective = d.Configured
		if d.Status == "inactive" {
			d.Reason = "notGranted"
		}
	}
	if source != 0 {
		pending := &PendingDirectoryMigration{
			SourceVersion: source, MemberRead: snapshot.MemberRead, GroupDirectoryRead: snapshot.GroupDirectoryRead,
			EnrollmentRead: snapshot.EnrollmentRead, Decisions: []string{"revoke"},
		}
		// Only an actual residual Member grant permits a fresh decision. Invalid
		// evidence and prior group selections can never authorize a new right.
		if snapshot.MemberRead.Status == "pendingReview" && snapshot.OwnerOrganizationID == d.OwnerOrganizationID &&
			d.OrganizationEnabled && d.ClientEnabled && d.CredentialReady && d.Published && d.OwnerOrganizationID != d.OrganizationID {
			if d.Relationship == "none" {
				pending.Decisions = append(pending.Decisions, "enroll")
			} else if d.usable {
				pending.Decisions = append(pending.Decisions, "grant")
			}
		}
		d.Pending = pending
	}
	return d, nil
}

func directoryRecordFor(ctx context.Context, db queryer, org, client string) (directoryRecord, error) {
	if !validOIDCClientID(client) {
		return directoryRecord{}, ErrInvalid
	}
	return scanDirectoryRecord(db.QueryRow(ctx, directoryReviewQuery+" WHERE usable OR configured OR source_version<>0",
		keyOf[Organization](org), keyOf[OIDCApplication](client)))
}

func (s *ManagementService) DirectoryGrant(ctx context.Context, p Principal, org, client string) (DirectoryGrant, error) {
	if err := s.authorizeDirectoryReview(ctx, s.store.pool, p, org); err != nil {
		return DirectoryGrant{}, err
	}
	d, err := directoryRecordFor(ctx, s.store.pool, org, client)
	return d.DirectoryGrant, err
}

func (s *ManagementService) DirectoryGrants(ctx context.Context, p Principal, org, after string, limit int, filter DirectoryGrantFilter) (Page[DirectoryGrant], error) {
	page := Page[DirectoryGrant]{Items: []DirectoryGrant{}}
	cursor, ok := directoryCursor[OIDCApplication](after, limit)
	if !ok || filter.ClientID != "" && !validOIDCClientID(filter.ClientID) ||
		!slices.Contains([]string{"", "active", "inactive", "pendingReview"}, filter.Status) ||
		!slices.Contains([]string{"", "lookup", "read", "groupDirectoryRead", "enrollmentRead"}, filter.Permission) {
		return page, ErrInvalid
	}
	if err := s.authorizeDirectoryReview(ctx, s.store.pool, p, org); err != nil {
		return page, err
	}
	rows, err := s.store.pool.Query(ctx, directoryReviewQuery+`
 WHERE (configured OR source_version<>0) AND ($3::uuid IS NULL OR client_id>$3)
 AND ($4='' OR status=$4)
 AND CASE $5::text WHEN 'lookup' THEN lookup WHEN 'read' THEN enumerate WHEN 'groupDirectoryRead' THEN groups
 WHEN 'enrollmentRead' THEN enrollments ELSE true END
 ORDER BY client_id LIMIT $6`, keyOf[Organization](org), OptionalKey[OIDCApplication](filter.ClientID), cursor, filter.Status, filter.Permission, limit+1)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(page.Items) == limit {
			page.NextAfter = page.Items[limit-1].ClientID
			break
		}
		d, err := scanDirectoryRecord(rows)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, d.DirectoryGrant)
	}
	return page, rows.Err()
}
