package identity

import "context"

// ServicePath selects how an already authenticated client is acting.
// There is deliberately no field for a caller-supplied subject.
type ServicePath struct {
	OrganizationID string
	ClientID       string
	Use            string
	BindingID      string
}

type ServiceSubject struct {
	ServicePath
	Kind    string
	ID      string
	Version string
}

// ResolveServiceSubject checks current authority to act, not client
// authentication or API permissions. Issuance must check all three in
// one transaction. Version pins the exact path for later online checks.
func ResolveServiceSubject(ctx context.Context, db queryer, path ServicePath) (ServiceSubject, error) {
	subject, paused, err := readServiceSubject(ctx, db, path)
	if paused {
		return ServiceSubject{}, ErrNotFound
	}
	return subject, err
}

// Existing delegations remain reviewable and revocable while their actor
// is paused. A pause does not change the version of a trusted path.
func readServiceSubject(ctx context.Context, db queryer, path ServicePath) (ServiceSubject, bool, error) {
	org := ParseKey[Organization](path.OrganizationID)
	if !org.Valid() || !ParseRuntimeUUID(path.ClientID).Valid || (path.Use == "host") != (path.BindingID != "") {
		return ServiceSubject{}, false, ErrInvalid
	}
	subject := ServiceSubject{ServicePath: path}
	var paused bool
	var organization, controller, account, revision int64
	var err error
	switch path.Use {
	case "account":
		subject.Kind = "serviceAccount"
		err = db.QueryRow(ctx, `SELECT a.id,o.lifecycle_revision,a.lifecycle_revision,a.client_revision
 FROM service_accounts a JOIN organizations o ON o.id=a.organization_id
 WHERE a.organization_id=$1 AND a.client_id=$2 AND a.client_status='active'
 AND a.status='active' AND o.status='enabled'`, org, ParseKey[ServiceClient](path.ClientID)).Scan(
			ScanKey[ServiceAccount](&subject.ID), &organization, &account, &revision)
	case "application", "host":
		if path.Use == "host" && !ParseKey[TrustBinding](path.BindingID).Valid() {
			return ServiceSubject{}, false, ErrInvalid
		}
		subject.Kind = "applicationIdentity"
		subjectKey := ScanKey[ApplicationIdentity](&subject.ID)
		if path.Use == "host" {
			subject.Kind = "serviceAccount"
			subjectKey = ScanKey[ServiceAccount](&subject.ID)
		}
		err = db.QueryRow(ctx, `SELECT coalesce(a.id,i.id),o.lifecycle_revision,owner.lifecycle_revision,
 coalesce(a.lifecycle_revision,0),coalesce(b.revision,i.service_revision),NOT c.enabled
 `+applicationIdentityFrom+`
 JOIN organizations owner ON owner.id=c.owner_organization_id
 LEFT JOIN service_trust_bindings b ON b.identity_id=i.id AND b.id=$3 AND b.trusted
 LEFT JOIN service_accounts a ON a.id=b.account_id AND a.organization_id=o.id
 WHERE i.organization_id=$1 AND i.client_id=$2 AND `+serviceApplication+`
 AND NOT c.system AND owner.status='enabled'
 AND (($3::uuid IS NULL AND i.service_enabled) OR ($3 IS NOT NULL AND a.status='active'))`,
			org, ParseKey[OIDCApplication](path.ClientID), OptionalKey[TrustBinding](path.BindingID)).Scan(
			subjectKey, &organization, &controller, &account, &revision, &paused)
	default:
		return ServiceSubject{}, false, ErrInvalid
	}
	if err != nil {
		return ServiceSubject{}, false, storageError(err)
	}
	subject.Version = reviewKey("service path", subject, organization, controller, account, revision)
	return subject, paused, nil
}
