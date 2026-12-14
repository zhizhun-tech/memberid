-- Keep raw documents, token identifiers and credentials inside PostgreSQL.
WITH requests AS (
    SELECT * FROM authentication_requests WHERE consumed_at IS NULL AND expires_at>now()
), grants AS (
    SELECT * FROM oidc_grants WHERE revoked_at IS NULL AND least(expires_at,absolute_expires_at)>now()
), links AS (
    SELECT * FROM account_link_requests WHERE state IN ('ready','pending') AND expires_at>now()
), logouts AS (
    SELECT subject FROM oidc_logout_sessions WHERE logged_out_at IS NULL OR next_attempt_at IS NOT NULL
), registrations AS (
    SELECT client_id AS id FROM oidc_clients UNION ALL SELECT id FROM saml_service_providers
), documents(protocol,client_id,data) AS (
    SELECT 'oidc',client_id,data FROM grants
    UNION ALL SELECT 'oidc',g.client_id,t.data FROM oidc_access_tokens t JOIN grants g ON g.id=t.grant_id WHERE t.expires_at>now()
    UNION ALL SELECT 'oidc',g.client_id,t.data FROM oidc_refresh_tokens t JOIN grants g ON g.id=t.grant_id WHERE t.consumed_at IS NULL
    UNION ALL SELECT protocol,coalesce(saml_service_provider_id,client_id),data FROM requests
    UNION ALL SELECT 'oidc',client_id,data FROM links
)
SELECT jsonb_build_object(
    'uuidLoginNames',(SELECT count(*) FROM organization_login_slugs
        WHERE slug ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    'unreservedApplications',(SELECT count(*) FROM registrations r WHERE NOT EXISTS (SELECT FROM application_ids a WHERE a.id=r.id)),
    'inconsistentClientReferences',(SELECT count(*) FROM documents d WHERE
        (protocol='oidc' AND client_id IS NOT NULL AND NOT EXISTS (SELECT FROM oidc_clients c WHERE c.client_id=d.client_id))
        OR (nullif(data->>'clientId','') IS NOT NULL AND data->>'clientId' IS DISTINCT FROM resource_id(client_id,'app'))),
    'inconsistentSAMLReferences',(SELECT count(*) FROM requests WHERE protocol='saml'
        AND data#>>'{saml,serviceProviderId}' <> resource_id(saml_service_provider_id,'app')),
    'unresolvedIdentityReferences',(SELECT count(*) FROM documents d WHERE
        (nullif(data->>'memberId','') IS NOT NULL AND NOT EXISTS (SELECT FROM members m
            WHERE m.id=resource_uuid(d.data->>'memberId','mbr') AND (nullif(d.data->>'organizationId','') IS NULL
            OR m.organization_id=resource_uuid(d.data->>'organizationId','org'))))
        OR (nullif(data->>'organizationId','') IS NOT NULL AND NOT EXISTS (SELECT FROM organizations o
            WHERE o.id=resource_uuid(d.data->>'organizationId','org')))
        OR (nullif(data->>'factorId','') IS NOT NULL AND NOT EXISTS (SELECT FROM authentication_factors f
            WHERE f.id=resource_uuid(d.data->>'factorId','af')))),
    'unresolvedLogoutSubjects',(SELECT count(*) FROM logouts l
        WHERE NOT EXISTS (SELECT FROM members WHERE id=resource_uuid(l.subject,'mbr'))
          AND NOT EXISTS (SELECT FROM authentication_factors WHERE id=resource_uuid(l.subject,'af'))),
    'malformedProtocolDocuments',(SELECT count(*) FROM documents WHERE jsonb_typeof(data)<>'object'
        OR (data ? 'apiAccess' AND jsonb_typeof(data->'apiAccess')<>'object')),
    'unresolvedAPIReferences',(SELECT count(*) FROM documents d
        CROSS JOIN LATERAL jsonb_object_keys(CASE WHEN jsonb_typeof(data->'apiAccess')='object' THEN data->'apiAccess' END) a(id)
        WHERE NOT EXISTS (SELECT FROM oauth_api_resources r WHERE r.id=resource_uuid(a.id,'api')))
), jsonb_build_object(
    'oidcClients',(SELECT count(*) FROM oidc_clients),
    'samlProviders',(SELECT count(*) FROM saml_service_providers WHERE retired_at IS NULL),
    'samlNameIDs',(SELECT count(*) FROM saml_name_ids),
    'apiResources',(SELECT count(*) FROM oauth_api_resources),
    'apiDecisions',(SELECT count(*) FROM oauth_api_decisions),
    'apiDelegations',(SELECT count(*) FROM oauth_api_delegations),
    'applicationIdentities',(SELECT count(*) FROM management_application_identities),
    'memberUpdateReceipts',(SELECT count(*) FROM member_updates),
    'enrollmentReceipts',(SELECT count(*) FROM organization_enrollments),
    'managementEvents',(SELECT count(*) FROM management_events),
    'authenticationEvents',(SELECT count(*) FROM authentication_events),
    'protocolDocuments',(SELECT count(*) FROM authentication_requests)+(SELECT count(*) FROM authentication_sessions)
        +(SELECT count(*) FROM account_link_requests)+(SELECT count(*) FROM oidc_grants)
        +(SELECT count(*) FROM oidc_access_tokens)+(SELECT count(*) FROM oidc_refresh_tokens),
    'authenticationRequests',(SELECT count(*) FROM requests),
    'authenticationSessions',(SELECT count(*) FROM authentication_sessions
        WHERE revoked_at IS NULL AND least(expires_at,absolute_expires_at)>now()),
    'accountLinks',(SELECT count(*) FROM links),
    'grants',(SELECT count(*) FROM grants),
    'accessTokens',(SELECT count(*) FROM oidc_access_tokens WHERE expires_at>now()),
    'refreshTokens',(SELECT count(*) FROM oidc_refresh_tokens t JOIN grants g ON g.id=t.grant_id WHERE t.consumed_at IS NULL),
    'applicationTokens',(SELECT count(*) FROM management_application_tokens WHERE expires_at>now()),
    'logoutAssociations',(SELECT count(*) FROM logouts),
    'consoleLogins',(SELECT count(*) FROM console_logins WHERE expires_at>now()),
    'consoleSessions',(SELECT count(*) FROM console_sessions WHERE least(expires_at,absolute_expires_at)>now())
)
