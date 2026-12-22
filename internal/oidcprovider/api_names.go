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
	err := db.QueryRow(ctx, "SELECT id FROM oauth_api_resources WHERE resource_uri=$1 AND enabled", prefix).Scan(identity.ScanKey[identity.APIResource](&id))
	if errors.Is(err, pgx.ErrNoRows) {
		return "", oidc.ErrInvalidTarget()
	}
	return id, err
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
		target, prefix = targets[0], targets[0]
		if id, ok := strings.CutPrefix(target, "api://"); ok {
			target = g.APIAccess[id].URI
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
			if s[:pos] != b.URI && s[:pos] != "api://"+id {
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
		if prefix != "" && (g.APIPrefixes[s] != "" || strings.HasPrefix(prefix, "api://")) {
			names[s] = prefix
		} else if original := g.APIPrefixes[s]; original != "" {
			if original != target {
				original = "api://" + id
			}
			names[s] = original
		}
	}
	projected.APIPrefixes = names
	return projected, nil
}

// Re-resolve by immutable identity, never by the old spelling. Only modify
// this exchange's projection, leaving the RT and issued tokens untouched.
func (g grant) currentRecipients(ctx context.Context, db databaseReader) (grant, error) {
	if len(g.APIPrefixes) == 0 {
		return g, nil
	}
	g.APIAccess = maps.Clone(g.APIAccess)
	audience := slices.Clone(g.Audience)
	for id, b := range g.APIAccess {
		var uri string
		if err := db.QueryRow(ctx, "SELECT resource_uri FROM oauth_api_resources WHERE id=$1", identity.ParseKey[identity.APIResource](id)).Scan(&uri); err != nil {
			return grant{}, err
		}
		for i, old := range g.Audience {
			if old == b.URI {
				audience[i] = uri
			}
		}
		b.URI = uri
		g.APIAccess[id] = b
	}
	g.Audience = audience
	return g, nil
}
