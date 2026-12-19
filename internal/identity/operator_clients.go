package identity

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// OperatorClientRequest describes one installation-owned reference. The
// issuer comes from protected configuration, independently of Resource.
type OperatorClientRequest struct {
	Reference, Issuer, Profile, DisplayName          string
	Resource, OwnerOrganizationID                    string
	RedirectURIs                                     []string
	BackchannelLogoutURI                             string
	SessionRefresh, Preauthorized, ClientCredentials bool
	OIDCGrantLimits
	Console *ConsoleAdoption
}

type ConsoleAdoption struct {
	ClientID, Origin, SecretHash string
	ExpectedRevision             int64
}

type OperatorClientResult struct {
	ClientID    string   `json:"clientId"`
	Revision    int64    `json:"revision"`
	Status      string   `json:"status"`
	Differences []string `json:"differences,omitempty"`
}

func (store *Store) desiredClient(req OperatorClientRequest) (OIDCClientRegistration, error) {
	var reg OIDCClientRegistration
	if !validText(req.Reference, 128) || strings.TrimSpace(req.Reference) != req.Reference ||
		!validText(req.DisplayName, 128) || req.Issuer == "" || !req.OIDCGrantLimits.Valid() {
		return reg, ErrInvalid
	}
	reg.DisplayName, reg.Enabled = req.DisplayName, true
	c := &reg.Client
	c.SubjectKind = "member"
	if req.BackchannelLogoutURI != "" {
		if req.Profile != "web" || !ValidBackchannelLogoutURI(req.BackchannelLogoutURI) {
			return reg, errors.New("back-channel logout requires a web client and an exact HTTPS logout URI")
		}
		c.BackchannelLogoutURI, c.BackchannelLogoutSessionRequired = req.BackchannelLogoutURI, true
	}
	if req.Profile == "application" {
		if !req.ClientCredentials || !ValidID(req.OwnerOrganizationID, OrganizationKind) ||
			req.Resource != "" || req.Console != nil || len(req.RedirectURIs) != 0 ||
			req.SessionRefresh || req.Preauthorized || req.OIDCGrantLimits != (OIDCGrantLimits{}) {
			return reg, errors.New("application requires an owner and client credentials without interactive policy")
		}
		reg.OwnerOrganizationID, c.OrganizationID = req.OwnerOrganizationID, req.OwnerOrganizationID
		c.ClientCredentials = true
		return reg, nil
	}
	if req.Resource != req.Issuer+ManagementResourcePath || req.OwnerOrganizationID != "" || req.ClientCredentials {
		return reg, errors.New("interactive clients require the exact issuer management resource and no application credentials or owner override")
	}
	reg.System, reg.OwnerOrganizationID, c.ManagementAccess = true, store.systemOrganizationID, true
	c.OIDCGrantLimits = req.OIDCGrantLimits
	switch req.Profile {
	case "native":
		if req.Console != nil || req.SessionRefresh || req.Preauthorized ||
			len(req.RedirectURIs) > 0 && !slices.Equal(req.RedirectURIs, []string{ManagementCLIRedirect}) {
			return reg, errors.New("native clients use the fixed loopback callback, interactive consent and no refresh")
		}
		c.ManagementCLI = true
		c.RedirectURIs = []string{ManagementCLIRedirect}
	case "web":
		if len(req.RedirectURIs) == 0 {
			return reg, errors.New("web clients require an exact HTTPS callback")
		}
		c.RedirectURIs = slices.Sorted(slices.Values(req.RedirectURIs))
		for i, uri := range c.RedirectURIs {
			if _, err := ParseExactURL(uri, false); err != nil || i > 0 && c.RedirectURIs[i-1] == uri {
				return reg, errors.New("expected distinct exact HTTPS callbacks")
			}
		}
		c.SessionRefresh, c.Preauthorized = req.SessionRefresh, req.Preauthorized
	default:
		return reg, errors.New("choose web, native or application")
	}
	return reg, nil
}

func clientDifferences(want, got OIDCClientRegistration) []string {
	var fields []string
	check := func(name string, ok bool) {
		if !ok {
			fields = append(fields, name)
		}
	}
	a, b := want.Client, got.Client
	check("displayName", want.DisplayName == got.DisplayName)
	check("enabled", got.Enabled)
	check("ownerOrganizationId", want.OwnerOrganizationID == got.OwnerOrganizationID)
	check("profile", want.System == got.System && b.SubjectKind == "member" && a.OrganizationID == b.OrganizationID &&
		a.ManagementCLI == b.ManagementCLI && a.ClientCredentials == b.ClientCredentials)
	check("resource", a.ManagementAccess == b.ManagementAccess)
	check("redirectUris", slices.Equal(a.RedirectURIs, slices.Sorted(slices.Values(b.RedirectURIs))))
	check("backchannelLogout", a.BackchannelLogoutURI == b.BackchannelLogoutURI && a.BackchannelLogoutSessionRequired == b.BackchannelLogoutSessionRequired)
	check("refresh", !b.Refresh && a.SessionRefresh == b.SessionRefresh)
	check("preauthorized", a.Preauthorized == b.Preauthorized)
	check("grantLimits", a.OIDCGrantLimits == b.OIDCGrantLimits)
	check("evidence", b.EvidenceScope == "" && b.EvidenceAudience == "")
	check("credential", a.ManagementCLI && b.SecretSHA256 == "" || !a.ManagementCLI && validOIDCSecretHash(b.SecretSHA256))
	return fields
}

// RegisterOperatorClient serializes reference lookup, creation or explicit
// console adoption and one-time delivery. Repeats only compare live settings.
func (store *Store) RegisterOperatorClient(ctx context.Context, principal Principal, req OperatorClientRequest, secretHash string, deliver func() error) (OperatorClientResult, error) {
	var result OperatorClientResult
	if principal.kind != operatorPrincipal {
		return result, ErrForbidden
	}
	want, err := store.desiredClient(req)
	if err != nil {
		return result, err
	}
	if (want.Client.ManagementCLI || req.Console != nil) && (secretHash != "" || deliver != nil) {
		return result, ErrInvalid
	}
	err = pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		var issuer, id string
		err := tx.QueryRow(ctx, `SELECT issuer,client_id FROM operator_client_registrations WHERE registration_reference=$1`,
			req.Reference).Scan(&issuer, ScanKey[OIDCApplication](&id))
		if err == nil {
			current, err := LockOIDCClient(ctx, tx, id)
			if err != nil {
				return err
			}
			if req.Console != nil && !store.consoleEligible(current, *req.Console) {
				return ErrConflict
			}
			result = OperatorClientResult{ClientID: id, Revision: current.Revision, Status: "unchanged"}
			result.Differences = clientDifferences(want, current)
			if issuer != req.Issuer {
				result.Differences = append(result.Differences, "issuer")
			}
			if len(result.Differences) > 0 {
				result.Status = "drift"
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		if req.Console != nil {
			result, err = store.adoptConsole(ctx, tx, principal, want, *req.Console)
			if err != nil {
				return err
			}
		} else {
			if !want.Client.ManagementCLI && deliver == nil {
				return errors.New("new confidential clients require a protected secret file")
			}
			want.Client.SecretSHA256 = secretHash
			app, err := store.createOIDCClientTx(ctx, tx, principal, want, OIDCURLPolicy{}, oidcClientsResource.require(actionCreate))
			if err != nil {
				return err
			}
			result = OperatorClientResult{ClientID: app.ClientID, Revision: app.Revision, Status: "created"}
		}
		if _, err = tx.Exec(ctx, `INSERT INTO operator_client_registrations(registration_reference,issuer,client_id) VALUES($1,$2,$3)`,
			req.Reference, req.Issuer, keyOf[OIDCApplication](result.ClientID)); err != nil {
			return storageError(err)
		}
		if deliver != nil {
			return deliver()
		}
		return nil
	})
	if err != nil {
		return OperatorClientResult{}, err
	}
	return result, nil
}

type ConsoleInspection struct {
	Application      OIDCApplication `json:"application"`
	ManagementAccess bool            `json:"managementAccess"`
	Eligible         bool            `json:"eligible"`
	SecretMatches    bool            `json:"secretMatches"`
}

func (store *Store) consoleEligible(reg OIDCClientRegistration, console ConsoleAdoption) bool {
	u, err := ParseExactURL(console.Origin, false)
	c := reg.Client
	return err == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery &&
		reg.Enabled && reg.System && reg.OwnerOrganizationID == store.systemOrganizationID && !reg.Published &&
		c.ID == console.ClientID && c.OrganizationID == "" && c.SubjectKind == "member" &&
		validOIDCSecretHash(c.SecretSHA256) && c.SecretSHA256 == console.SecretHash &&
		!c.ManagementCLI && !c.ClientCredentials && !c.Refresh && c.EvidenceScope == "" && c.EvidenceAudience == "" &&
		slices.Equal(c.RedirectURIs, []string{console.Origin + "/auth/callback"})
}

func (store *Store) InspectConsole(ctx context.Context, principal Principal, console ConsoleAdoption) (ConsoleInspection, error) {
	if principal.kind != operatorPrincipal {
		return ConsoleInspection{}, ErrForbidden
	}
	reg, err := store.OIDCClient(ctx, console.ClientID)
	if err != nil {
		return ConsoleInspection{}, err
	}
	return ConsoleInspection{Application: reg.Application(), ManagementAccess: reg.Client.ManagementAccess,
		Eligible: store.consoleEligible(reg, console), SecretMatches: reg.Client.SecretSHA256 == console.SecretHash}, nil
}

func (store *Store) adoptConsole(ctx context.Context, tx pgx.Tx, principal Principal, want OIDCClientRegistration, console ConsoleAdoption) (OperatorClientResult, error) {
	var result OperatorClientResult
	if !validOIDCClientID(console.ClientID) || console.ExpectedRevision < 1 {
		return result, ErrInvalid
	}
	if err := authorizeAll(ctx, tx, principal, oidcClientResource.require(actionUpdate, console.ClientID)); err != nil {
		return result, err
	}
	id := keyOf[OIDCApplication](console.ClientID)
	reg, err := scanOIDCClient(tx.QueryRow(ctx, "SELECT "+oidcClientColumns()+" FROM oidc_clients WHERE client_id=$1 FOR UPDATE", id))
	if err != nil {
		return result, err
	}
	if reg.Revision != console.ExpectedRevision {
		return result, ErrConflict
	}
	if !store.consoleEligible(reg, console) {
		return result, errors.New("console is ineligible, register a replacement")
	}
	previous := map[string]any{"managementAccess": reg.Client.ManagementAccess, "sessionRefresh": reg.Client.SessionRefresh}
	// Never change a recipient, waive consent or remove existing renewal.
	reg.Client.ManagementAccess = true
	enableRefresh := want.Client.SessionRefresh && !reg.Client.SessionRefresh
	if enableRefresh {
		reg.Client.SessionRefresh = true
	}
	if len(clientDifferences(want, reg)) > 0 {
		return result, errors.New("console settings differ, inspect the registration or register a replacement")
	}
	reg.Revision++
	if _, err = tx.Exec(ctx, `UPDATE oidc_clients SET revision=$2,registration=$3::jsonb-'client_id'-'organizationId',
 login_revision=CASE WHEN $4 THEN $2 ELSE login_revision END WHERE client_id=$1`,
		id, reg.Revision, reg.Client, enableRefresh); err != nil {
		return result, err
	}
	changes := map[string]any{"clientId": reg.Client.ID, "displayName": reg.DisplayName, "managementAccess": true, "sessionRefresh": reg.Client.SessionRefresh, "revision": reg.Revision}
	if err := managementEvent(ctx, tx, principal, reg.OwnerOrganizationID, "", "oidc.application.adopt", changes, previous); err != nil {
		return result, err
	}
	return OperatorClientResult{ClientID: reg.Client.ID, Revision: reg.Revision, Status: "adopted"}, nil
}
