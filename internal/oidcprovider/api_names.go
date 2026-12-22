package oidcprovider

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// Keep selectors separate from the authorization keys. Never fetch, trim or
// URL-normalize a supplied identifier. The last slash separates the local name.
func qualifiedName(s string) bool {
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "api://")
}

func resolveAPI(ctx context.Context, db databaseReader, prefix string) (string, error) {
	if id, ok := strings.CutPrefix(prefix, "api://"); ok {
		if !identity.ValidID(id, identity.APIResourceKind) {
			return "", oidc.ErrInvalidTarget()
		}
		return id, nil
	}
	var id string
	err := db.QueryRow(ctx, `SELECT id FROM oauth_api_resources
 WHERE enabled AND (resource_uri=$1 OR id=(SELECT resource_id FROM oauth_api_domain_bindings WHERE uri=$1))`,
		prefix).Scan(identity.ScanKey[identity.APIResource](&id))
	if errors.Is(err, pgx.ErrNoRows) {
		return "", oidc.ErrInvalidTarget()
	}
	return id, err
}

// Read the live names by ID. An identifier stored in an old authorization
// is evidence of the original request, never proof of a current binding.
func registeredURIs(ctx context.Context, db databaseReader, id string) ([]string, error) {
	var names []string
	err := db.QueryRow(ctx, `SELECT ARRAY[resource_uri,'api://'||id::text] ||
 ARRAY(SELECT uri FROM oauth_api_domain_bindings WHERE resource_id=r.id)
 FROM oauth_api_resources r WHERE id=$1 AND enabled`, identity.ParseKey[identity.APIResource](id)).Scan(&names)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, oidc.ErrInvalidTarget()
	}
	return names, err
}

// Resolve each prefix once. Validate the spelling again against the approved
// resource under lock before issuance, including after a concurrent URI edit.
func resolveAPINames(ctx context.Context, db databaseReader, scopes []string) ([]string, map[string]string, error) {
	if !slices.ContainsFunc(scopes, qualifiedName) {
		return scopes, nil, nil
	}
	normalized := slices.Clone(scopes)
	prefixes, ids := map[string]string{}, map[string]string{}
	for i, scope := range scopes {
		if isAPIScope(scope) {
			return nil, nil, oidc.ErrInvalidScope()
		}
		if !qualifiedName(scope) {
			continue
		}
		pos := strings.LastIndexByte(scope, '/')
		prefix, name := scope[:pos], scope[pos+1:]
		id, ok := ids[prefix]
		if !ok {
			var err error
			id, err = resolveAPI(ctx, db, prefix)
			if err != nil {
				return nil, nil, err
			}
			ids[prefix] = id
		}
		normalized[i] = id + "/" + name
		prefixes[normalized[i]] = prefix
	}
	return normalized, prefixes, nil
}

// Service credentials and exchanges authorize exactly one API. Normalize
// the request under the issuance lock and keep its spelling for the client.
func singleAPIRequest(ctx context.Context, db databaseReader, targets, scopes []string) (grant, error) {
	if len(targets) > 1 || len(targets) == 1 && targets[0] == "" {
		return grant{}, oidc.ErrInvalidTarget()
	}
	if len(scopes) == 0 {
		return grant{}, oidc.ErrInvalidScope()
	}
	keys, names, err := resolveAPINames(ctx, db, scopes)
	if err != nil {
		return grant{}, err
	}
	id, ok := apiScope(keys[0])
	if !ok {
		return grant{}, oidc.ErrInvalidScope()
	}
	for i, key := range keys {
		if resource, ok := apiScope(key); !ok || resource != id || slices.Contains(keys[:i], key) {
			return grant{}, oidc.ErrInvalidScope()
		}
	}
	uris, err := registeredURIs(ctx, db, id)
	if err != nil {
		return grant{}, err
	}
	if len(targets) == 1 && !slices.Contains(uris, targets[0]) {
		return grant{}, oidc.ErrInvalidTarget()
	}
	if len(names) == 0 {
		if len(targets) == 0 {
			return grant{}, oidc.ErrInvalidTarget()
		}
		names = make(map[string]string, len(keys))
		for _, key := range keys {
			names[key] = targets[0]
		}
	}
	return grant{Scopes: keys, APIPrefixes: names}, nil
}

func (g grant) scopeName(token string) string {
	if prefix := g.APIPrefixes[token]; prefix != "" {
		_, name, _ := strings.Cut(token, "/")
		return prefix + "/" + name
	}
	return token
}

func (g grant) responseScopes() []string {
	scopes := slices.Clone(g.Scopes)
	for i, token := range scopes {
		scopes[i] = g.scopeName(token)
	}
	return scopes
}

// Only project a single recipient's authorized permissions. The grant keeps
// its resource-qualified keys independently of the signed API vocabulary.
func localAPIScopes(scopes []string) string {
	names := make([]string, len(scopes))
	for i, s := range scopes {
		_, names[i], _ = strings.Cut(s, "/")
	}
	return strings.Join(names, " ")
}

func (g grant) apiClaims() ([]string, string) {
	if len(g.Scopes) > 0 {
		if id, ok := apiScope(g.Scopes[0]); ok {
			return []string{id}, localAPIScopes(g.Scopes)
		}
	}
	return g.Audience, strings.Join(g.Scopes, " ")
}

// Select within a locked grant. A supplied selector must still match. Only
// an omitted selector can fall back to the original API's permanent name.
func (g grant) selectAPI(targets, scopes []string, userinfo string) (grant, error) {
	if len(targets) > 1 || len(targets) == 1 && targets[0] == "" {
		return grant{}, oidc.ErrInvalidTarget()
	}
	var target, prefix string
	if len(targets) == 1 {
		prefix = targets[0]
		if prefix == userinfo {
			target = userinfo
		} else {
			for _, b := range g.APIAccess {
				if slices.Contains(b.activeURIs, prefix) {
					target = b.URI
					break
				}
			}
			if target == "" {
				return grant{}, oidc.ErrInvalidTarget()
			}
		}
	}
	requested := slices.Clone(scopes)
	names := map[string]string{}
	for i, s := range scopes {
		if !qualifiedName(s) {
			continue
		}
		pos := strings.LastIndexByte(s, '/')
		found := false
		for id, b := range g.APIAccess {
			if !slices.Contains(b.activeURIs, s[:pos]) {
				continue
			}
			if target != "" && target != b.URI {
				return grant{}, oidc.ErrInvalidTarget()
			}
			target = b.URI
			requested[i] = id + s[pos:]
			names[requested[i]] = s[:pos]
			found = true
			break
		}
		if !found {
			return grant{}, oidc.ErrInvalidTarget()
		}
	}
	if target == "" && len(targets) == 0 && len(g.Audience) == 1 {
		target = g.Audience[0]
	}
	if target == "" || !slices.Contains(g.Audience, target) {
		return grant{}, oidc.ErrInvalidTarget()
	}
	projected, err := g.resourceToken(target, userinfo, requested)
	if err != nil {
		return grant{}, err
	}
	if target == userinfo {
		projected.APIPrefixes = nil
		return projected, nil
	}
	if len(names) > 0 && len(names) != len(requested) {
		return grant{}, oidc.ErrInvalidScope()
	}
	for _, s := range projected.Scopes {
		id, _ := apiScope(s)
		if names[s] != "" {
			continue
		}
		if prefix != "" {
			names[s] = prefix
			continue
		}
		original := g.APIPrefixes[s]
		if original == "" {
			original = g.APIAccess[id].URI
		}
		if !slices.Contains(g.APIAccess[id].activeURIs, original) {
			original = "api://" + id
		}
		names[s] = original
	}
	projected.APIPrefixes = names
	return projected, nil
}

// Re-resolve by immutable identity, never by the old spelling. Only modify
// this exchange's projection, leaving the RT and issued tokens untouched.
func (g grant) currentRecipients(ctx context.Context, db databaseReader) (grant, error) {
	g.APIAccess = maps.Clone(g.APIAccess)
	for id, b := range g.APIAccess {
		if b.suspended {
			delete(g.APIAccess, id)
			continue
		}
		uris, err := registeredURIs(ctx, db, id)
		if err != nil {
			return grant{}, err
		}
		b.activeURIs = uris
		g.APIAccess[id] = b
	}
	return g, nil
}
