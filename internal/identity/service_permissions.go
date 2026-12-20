package identity

import (
	"context"
	"slices"
)

type ServicePermission struct {
	ResourceID  string `json:"resourceId"`
	ResourceURI string `json:"resourceUri"`
	Scope       string `json:"scope"`
}

// Each permission keeps its own approval generations. Adding a permission
// cannot enlarge a token or invalidate an unrelated approved permission.
type ServiceAuthorization struct {
	Subject   ServiceSubject
	Resource  APIResource
	Revisions map[string][]string
	Version   string
}

// ReadServiceAuthorization runs inside the caller's issuance or validation
// transaction. Input scopes are qualified, with no implicit defaults.
func ReadServiceAuthorization(ctx context.Context, db queryer, path ServicePath, resource string, scopes []string) (ServiceAuthorization, error) {
	var a ServiceAuthorization
	if len(scopes) == 0 || len(scopes) > 64 {
		return a, ErrInvalid
	}
	subject, err := ResolveServiceSubject(ctx, db, path)
	if err != nil {
		return a, err
	}
	r, err := scanAPIResource(db.QueryRow(ctx, "SELECT "+apiResourceColumns+` FROM oauth_api_resources
 WHERE id=$1 AND enabled`, ParseKey[APIResource](resource)))
	if err != nil {
		return a, err
	}
	var lifecycle int64
	var granted map[string][]string
	err = db.QueryRow(ctx, `SELECT o.lifecycle_revision,coalesce((SELECT jsonb_object_agg(g.permission,
 jsonb_build_array(g.revision,c.revision,u.revision,s.revision)) FROM service_grants g
 JOIN service_grants c ON c.resource_id=g.resource_id AND c.recipient_id=g.recipient_id AND c.permission=g.permission
 AND c.authority='client' AND c.approved
 AND c.organization_id=coalesce((SELECT owner_organization_id FROM oidc_clients WHERE client_id=$2),
 (SELECT organization_id FROM service_accounts WHERE client_id=$2))
 JOIN service_grants u ON u.resource_id=g.resource_id AND u.recipient_id=g.recipient_id AND u.permission=g.permission
 AND u.authority='consumer' AND u.organization_id=$4 AND u.approved
 JOIN service_grants s ON s.resource_id=g.resource_id AND s.recipient_id=$3 AND s.permission=g.permission
 AND s.authority='subject' AND s.organization_id=$4 AND s.approved
 WHERE g.resource_id=$1 AND g.recipient_id=$2 AND g.authority='resource' AND g.approved
 AND g.organization_id=o.id),'{}') FROM organizations o WHERE o.id=$5 AND o.status='enabled'`,
		ParseKey[APIResource](resource), ParseRuntimeUUID(path.ClientID), ParseRuntimeUUID(subject.ID), ParseKey[Organization](path.OrganizationID), ParseKey[Organization](r.OwnerOrganizationID)).Scan(&lifecycle, &granted)
	if err != nil {
		return a, storageError(err)
	}
	revisions := make(map[string][]string)
	for _, scope := range scopes {
		i := slices.IndexFunc(r.Scopes, func(p APIScope) bool { return p.AllowsApplication() && r.ScopeToken(p.Name) == scope })
		if i < 0 || len(granted[r.Scopes[i].Name]) != 4 || revisions[scope] != nil {
			return a, ErrIneligible
		}
		revisions[scope] = granted[r.Scopes[i].Name]
	}
	return ServiceAuthorization{subject, r, revisions, reviewKey("service authorization", subject.Version, r.ID, lifecycle, revisions)}, nil
}

// A human reviewing a proposed path needs the intersection before the
// binding exists. This query cannot authorize requests.
func serviceAccessImpact(ctx context.Context, db queryer, org, client, subject string) ([]ServicePermission, string, error) {
	var permissions []ServicePermission
	var history string
	err := db.QueryRow(ctx, `SELECT coalesce(jsonb_agg(jsonb_build_object('resourceId',r.id,'resourceUri',r.resource_uri,'scope',g.permission)
 ORDER BY r.id,g.permission) FILTER(WHERE g.approved AND u.approved AND r.enabled AND o.status='enabled'),'[]'),
 coalesce(jsonb_agg(jsonb_build_array(g.revision,u.revision,o.lifecycle_revision,r.revision) ORDER BY r.id,g.permission)::text,'')
 FROM service_grants g JOIN oauth_api_resources r ON r.id=g.resource_id
 JOIN organizations o ON o.id=r.owner_organization_id
 LEFT JOIN service_grants u ON u.resource_id=g.resource_id AND u.recipient_id=$2 AND u.permission=g.permission
 AND u.authority='consumer' AND u.organization_id=g.organization_id
 WHERE g.authority='subject' AND g.organization_id=$1 AND g.recipient_id=$3`,
		ParseKey[Organization](org), ParseRuntimeUUID(client), ParseRuntimeUUID(subject)).Scan(&permissions, &history)
	return permissions, history, err
}

type ServiceGrantPath struct {
	ClientID    string   `json:"clientId"`
	ClientName  string   `json:"clientName"`
	SubjectID   string   `json:"subjectId"`
	SubjectName string   `json:"subjectName"`
	BindingID   string   `json:"bindingId,omitempty"`
	Available   bool     `json:"available"`
	Approved    []string `json:"approved"`
	Granted     []string `json:"granted"`
	Effective   []string `json:"effective"`
}

// Only the consuming organization can enumerate paths to local subjects.
// The client approval and subject grant remain independent when trust ends.
func localGrantPaths(ctx context.Context, db queryer, org, id, resource string) ([]ServiceGrantPath, string, error) {
	var paths []ServiceGrantPath
	var history string
	err := db.QueryRow(ctx, `WITH paths AS (
 SELECT c.client_id,c.display_name AS client_name,coalesce(a.id,i.id) AS subject_id,
 coalesce(a.display_name,c.display_name) AS subject_name,b.id AS binding_id,
 (`+availableApplication+`) AND owner.status='enabled' AND (a.id IS NULL OR a.status='active') AS available,
 jsonb_build_array(c.revision,i.service_revision,b.revision,a.revision,owner.lifecycle_revision) AS version
 FROM management_application_identities i JOIN organizations o ON o.id=i.organization_id
 JOIN oidc_clients c ON c.client_id=i.client_id JOIN organizations owner ON owner.id=c.owner_organization_id
 CROSS JOIN (VALUES(false),(true)) AS mode(hosted)
 LEFT JOIN service_trust_bindings b ON mode.hosted AND b.identity_id=i.id AND b.trusted
 LEFT JOIN service_accounts a ON a.id=b.account_id
 WHERE i.organization_id=$1 AND ((NOT mode.hosted AND i.service_enabled) OR b.id IS NOT NULL)
 UNION ALL
 SELECT a.client_id,a.display_name,a.id,a.display_name,NULL,a.status='active' AND a.client_status='active',
 to_jsonb(a.revision) FROM service_accounts a WHERE a.organization_id=$1 AND a.client_status IN ('active','disabled')
 ), impact AS (
 SELECT p.*,coalesce(array_agg(g.permission ORDER BY g.permission) FILTER(WHERE g.approved AND g.authority='consumer'),'{}') AS approved,
 coalesce(array_agg(g.permission ORDER BY g.permission) FILTER(WHERE g.approved AND g.authority='subject'),'{}') AS granted,
 jsonb_agg(g.revision ORDER BY g.authority,g.permission) AS revisions
 FROM paths p LEFT JOIN service_grants g ON g.resource_id=$3 AND g.organization_id=$1 AND
 ((g.recipient_id=p.client_id AND g.authority='consumer') OR (g.recipient_id=p.subject_id AND g.authority='subject'))
 WHERE p.subject_id=$2 OR p.client_id=$2
 GROUP BY p.client_id,p.client_name,p.subject_id,p.subject_name,p.binding_id,p.available,p.version)
 SELECT coalesce(jsonb_agg(jsonb_build_object('clientId',client_id,'clientName',client_name,'subjectId',subject_id,'subjectName',subject_name,
 'bindingId',binding_id,'available',available,'approved',approved,'granted',granted) ORDER BY client_id,subject_id),'[]'),
 coalesce(jsonb_agg(jsonb_build_array(version,revisions) ORDER BY client_id,subject_id)::text,'') FROM impact`,
		ParseKey[Organization](org), ParseRuntimeUUID(id), ParseKey[APIResource](resource)).Scan(&paths, &history)
	for i, p := range paths {
		paths[i].Effective = []string{}
		if p.Available {
			for _, permission := range p.Granted {
				if slices.Contains(p.Approved, permission) {
					paths[i].Effective = append(paths[i].Effective, permission)
				}
			}
		}
	}
	return paths, history, err
}
