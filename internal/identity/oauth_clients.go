package identity

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
)

// The registry selects a credential class. Its owner still authenticates the
// secret and checks current policy for the requested operation.
type OAuthClientKind string

const (
	ApplicationClient OAuthClientKind = "oidcApplication"
	DelegationClient  OAuthClientKind = "apiDelegation"
	VerifierClient    OAuthClientKind = "apiVerifier"

	// Frozen schema 52 spellings for the offline inventory and export.
	DelegationClientPrefix = "_delegate."
	VerifierPrefix         = "_verify."
)

type OAuthClient struct {
	Kind OAuthClientKind
	id   pgtype.UUID
}

func (c OAuthClient) DelegationID() string {
	var id resourceKey[APIDelegation]
	if c.Kind != DelegationClient || id.ScanUUID(c.id) != nil {
		return ""
	}
	return id.String()
}

func (c OAuthClient) publicID() string {
	if !c.id.Valid {
		return ""
	}
	switch c.Kind {
	case ApplicationClient:
		return ResourceUUID(c.id.Bytes).Encode(ApplicationKind)
	case DelegationClient:
		if id := c.DelegationID(); id != "" {
			return id
		}
	case VerifierClient:
		if ResourceUUID(c.id.Bytes).isUUIDv4() {
			return c.id.String()
		}
	}
	return ""
}

func (d APIDelegation) ActorClientID() string {
	if d.ServiceActor != nil {
		return d.ServiceActor.ClientID
	}
	return OAuthClient{Kind: DelegationClient, id: ParseKey[APIDelegation](d.ID).value}.publicID()
}

// Decode only a lookup key. Neither the input spelling nor the UUID version
// selects a registration. Require the exact registered spelling on return.
func oauthClientUUID(public string) pgtype.UUID {
	return ParseKey[OIDCApplication](public).value
}

func (store *Store) ResolveOAuthClient(ctx context.Context, public string) (OAuthClient, error) {
	client := OAuthClient{id: oauthClientUUID(public)}
	if !client.id.Valid {
		return OAuthClient{}, ErrNotFound
	}
	err := store.pool.QueryRow(ctx, "SELECT kind FROM resource_ids WHERE id=$1 AND NOT retired", client.id).Scan(&client.Kind)
	if err != nil {
		return OAuthClient{}, storageError(err)
	}
	if client.publicID() != public {
		return OAuthClient{}, ErrNotFound
	}
	return client, nil
}

// A signed act claim fixes the expected roles for offline validation. The
// online check additionally binds both IDs to the live grant and proposal.
func ValidActorClients(actor, original string) bool {
	d := OAuthClient{Kind: DelegationClient, id: oauthClientUUID(actor)}
	app := ParseKey[OIDCApplication](original)
	return actor != "" && d.publicID() == actor && app.Valid() && d.id != app.value
}
