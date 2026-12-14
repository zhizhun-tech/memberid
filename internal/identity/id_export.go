package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// IDExportRequest is an operator-reviewed selection of existing links for
// one issuer, client and (where applicable) consumer organization. Never
// enumerate a client's potential users from organization membership.
type IDExportRequest struct {
	Issuer           string   `json:"issuer"`
	ClientID         string   `json:"clientId"`
	OrganizationID   string   `json:"organizationId,omitempty"`
	SubjectKind      string   `json:"subjectKind,omitempty"`
	Subjects         []string `json:"subjects,omitempty"`
	OccupiedSubjects []string `json:"occupiedSubjects,omitempty"`
	ResourceID       string   `json:"resourceId,omitempty"`
	DelegationID     string   `json:"delegationId,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
}

type idChange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type idConfiguration struct {
	Client          *idChange  `json:"clientId,omitempty"`
	ServiceProvider *idChange  `json:"serviceProviderId,omitempty"`
	Organization    *idChange  `json:"organizationId,omitempty"`
	Resource        *idChange  `json:"resourceId,omitempty"`
	Scopes          []idChange `json:"scopes,omitempty"`
	ActorClient     *idChange  `json:"actorClientId,omitempty"`
	ActorSubject    *idChange  `json:"actorSubject,omitempty"`
}

// IDExport uses one unchanged issuer for both sides of every subject pair.
type IDExport struct {
	Version       int             `json:"version"`
	Issuer        string          `json:"issuer"`
	Protocol      string          `json:"protocol"`
	Configuration idConfiguration `json:"configuration"`
	SubjectKind   string          `json:"subjectKind,omitempty"`
	Accounts      []idChange      `json:"accounts,omitempty"`
}

var (
	ErrConsoleRegistrationMismatch = errors.New("console must match an enabled protected Member client and its exact callback")
	ErrConsoleCredentialMismatch   = errors.New("console credential does not match the registered client")
)

var errExport = errors.New("incomplete, conflicting or out-of-scope ID mapping request")

type exportKey struct{ kind, id string }
type exportIndex map[exportKey]idAssignment

func (m *idManifest) exportIndex() exportIndex {
	index := make(exportIndex, len(m.Mappings))
	for _, row := range m.Mappings {
		index[exportKey{row.Kind, row.ID}] = row
	}
	return index
}

func (index exportIndex) change(kind, id string) *idChange {
	row, ok := index[exportKey{kind, id}]
	if !ok || row.TargetUUID == "" {
		return nil
	}
	return &idChange{From: id, To: row.TargetUUID}
}

// ExportIDMapping resolves both assignments and disclosure scope in the
// same frozen-source snapshot. The request never supplies target values.
func ExportIDMapping(ctx context.Context, databaseURL string, installation IDManifestInstallation, data []byte, req IDExportRequest) (*IDExport, error) {
	var result *IDExport
	err := idManifestSnapshot(ctx, databaseURL, func(tx pgx.Tx) error {
		m, _, err := matchIDManifest(ctx, tx, installation, "verify", data)
		if err != nil {
			return err
		}
		if req.Issuer != m.Issuer {
			return errExport
		}
		result, err = m.exportIndex().project(ctx, tx, req)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (index exportIndex) project(ctx context.Context, tx pgx.Tx, req IDExportRequest) (*IDExport, error) {
	app := index[exportKey{"application", req.ClientID}]
	if app.State != "registered" || app.TargetUUID == "" {
		return nil, errExport
	}
	out := &IDExport{Version: 1, Issuer: req.Issuer, Protocol: app.Protocol, SubjectKind: req.SubjectKind}
	cfg := &out.Configuration
	if req.ResourceID == "" && (req.DelegationID != "" || len(req.Scopes) > 0) {
		return nil, errExport
	}
	if req.ResourceID != "" && req.SubjectKind != "member" {
		return nil, errExport
	}
	if req.SubjectKind == "" && (req.OrganizationID != "" || len(req.Subjects) > 0 || len(req.OccupiedSubjects) > 0) {
		return nil, errExport
	}
	if app.Protocol == "saml" {
		if req.SubjectKind != "" {
			return nil, errExport
		}
		cfg.ServiceProvider = index.change("application", req.ClientID)
		return out, nil
	}
	if app.Protocol != "oidc" {
		return nil, errExport
	}
	cfg.Client = index.change("application", req.ClientID)
	if req.SubjectKind == "" {
		return out, nil
	}
	reg, err := sourceOIDCClient(ctx, tx, req.ClientID)
	if err != nil {
		return nil, err
	}
	if !reg.Enabled {
		return nil, errExport
	}
	if req.SubjectKind != "factor" {
		cfg.Organization = index.change("organization", req.OrganizationID)
		if cfg.Organization == nil {
			return nil, errExport
		}
	}
	if err := index.accounts(ctx, tx, reg, req, out); err != nil {
		return nil, err
	}
	if req.ResourceID != "" {
		if err := index.api(ctx, tx, req, cfg); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (index exportIndex) accounts(ctx context.Context, tx pgx.Tx, reg OIDCClientRegistration, req IDExportRequest, out *IDExport) error {
	kind := req.SubjectKind
	if kind == "factor" {
		kind = "authenticationFactor"
	}
	occupied := make(map[string]bool, len(req.OccupiedSubjects)+len(req.Subjects))
	for _, id := range req.OccupiedSubjects {
		occupied[id] = true
	}
	for _, sub := range req.Subjects {
		change := index.change(kind, sub)
		if change == nil || occupied[change.To] {
			return errExport
		}
		occupied[change.To] = true
		out.Accounts = append(out.Accounts, *change)
		if req.SubjectKind == "factor" && index[exportKey{kind, sub}].SourceType != "phone" {
			return errExport
		}
	}
	client := parseResource[OIDCApplication](req.ClientID, source52)
	org := parseResource[Organization](req.OrganizationID, source52)
	var ok bool
	var err error
	switch req.SubjectKind {
	case "member":
		subjects := make([]MemberID, len(req.Subjects))
		for i, id := range req.Subjects {
			subjects[i] = parseResource[Member](id, source52)
		}
		if reg.Client.SubjectKind != "member" || len(reg.Client.RedirectURIs) == 0 {
			return errExport
		}
		err = tx.QueryRow(ctx, `SELECT ($3 OR EXISTS (SELECT FROM oidc_organization_application_policies
 WHERE client_id=$1 AND organization_id=$2 AND allowed))
 AND (SELECT count(*) FROM members WHERE organization_id=$2 AND id=ANY($4::uuid[]))=$5`,
			client, org, reg.System, subjects, len(req.Subjects)).Scan(&ok)
	case "factor":
		ok = reg.Client.SubjectKind == "factor" && req.OrganizationID == "" && len(req.Subjects) > 0
	case "applicationIdentity":
		if !reg.Client.ClientCredentials || len(req.Subjects) != 1 {
			return errExport
		}
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM management_application_identities
 WHERE client_id=$1 AND organization_id=$2 AND id=$3 AND assigned)`, client, org, parseResource[ApplicationIdentity](req.Subjects[0], source52)).Scan(&ok)
	default:
		return errExport
	}
	if err != nil {
		return err
	}
	if !ok {
		return errExport
	}
	return nil
}

func (index exportIndex) api(ctx context.Context, tx pgx.Tx, req IDExportRequest, cfg *idConfiguration) error {
	cfg.Resource = index.change("apiResource", req.ResourceID)
	if cfg.Resource == nil || len(req.Scopes) == 0 {
		return errExport
	}
	var available []APIScope
	if req.DelegationID == "" {
		approved, err := approvedAPI(ctx, tx, req.OrganizationID, req.ClientID, req.ResourceID, source52)
		if err != nil {
			return err
		}
		available = approved.Resource.Scopes
	} else {
		d, err := readDelegationForFormat(ctx, tx, req.DelegationID, source52)
		if err != nil {
			return err
		}
		if !d.Active || d.ClientID != req.ClientID || d.OrganizationID != req.OrganizationID {
			return errExport
		}
		switch req.ResourceID {
		case d.TargetID:
			available = d.Target.Scopes
		case d.SourceID:
			available = d.Source.Scopes
		default:
			return errExport
		}
		cfg.ActorClient = index.change("apiDelegation", d.ID)
		cfg.ActorSubject = index.change("apiResource", d.SourceID)
		if cfg.ActorClient == nil || cfg.ActorSubject == nil {
			return errExport
		}
		cfg.ActorClient.From = DelegationClientPrefix + d.ID
	}
	for i, name := range req.Scopes {
		if slices.Contains(req.Scopes[:i], name) || !slices.ContainsFunc(available, func(s APIScope) bool { return s.Name == name }) {
			return errExport
		}
		cfg.Scopes = append(cfg.Scopes, idChange{From: req.ResourceID + "/" + name, To: cfg.Resource.To + "/" + name})
	}
	return nil
}

// PlannedConsoleID checks the credential against the same protected
// registration whose callback and subject policy the inventory verifies.
func PlannedConsoleID(ctx context.Context, databaseURL string, installation IDManifestInstallation, data []byte, secretSHA256 string) (string, error) {
	var target string
	err := idManifestSnapshot(ctx, databaseURL, func(tx pgx.Tx) error {
		var err error
		target, err = plannedConsoleID(ctx, tx, installation, data, secretSHA256)
		return err
	})
	return target, err
}

func plannedConsoleID(ctx context.Context, tx pgx.Tx, installation IDManifestInstallation, data []byte, secretSHA256 string) (string, error) {
	if installation.Console == nil {
		return "", ErrConsoleRegistrationMismatch
	}
	m, _, err := matchIDManifest(ctx, tx, installation, "verify", data)
	if err != nil {
		return "", err
	}
	id := installation.Console.ClientID
	reg, err := sourceOIDCClient(ctx, tx, id)
	if err != nil {
		return "", err
	}
	if secretSHA256 == "" || reg.Client.SecretSHA256 != secretSHA256 {
		return "", ErrConsoleCredentialMismatch
	}
	change := m.exportIndex().change("application", id)
	if change == nil {
		return "", errExport
	}
	return change.To, nil
}

func sourceOIDCClient(ctx context.Context, tx pgx.Tx, id string) (OIDCClientRegistration, error) {
	var reg OIDCClientRegistration
	err := tx.QueryRow(ctx, "SELECT enabled,system,registration FROM oidc_clients WHERE client_id=$1", parseResource[OIDCApplication](id, source52)).Scan(&reg.Enabled, &reg.System, &reg.Client)
	return reg, storageError(err)
}
