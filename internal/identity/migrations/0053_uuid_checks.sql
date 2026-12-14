-- Historical slots, including legacy binding UUIDs, stay permanently retired.
ALTER TABLE resource_ids ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 4 OR (retired AND (kind='binding' OR uuid_extract_version(id) IS NOT DISTINCT FROM 7)));
ALTER TABLE installation_identities ADD CHECK (uuid_extract_version(root_member_id) IS NOT DISTINCT FROM 4);
ALTER TABLE authentication_requests ADD CHECK (client_id IS NULL OR uuid_extract_version(client_id) IS NOT DISTINCT FROM 4);
ALTER TABLE oidc_grants ADD CHECK (uuid_extract_version(client_id) IS NOT DISTINCT FROM 4);
ALTER TABLE console_logins ADD CHECK (switch_member_id IS NULL OR uuid_extract_version(switch_member_id) IS NOT DISTINCT FROM 4);
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['organizations','members','authentication_providers','authentication_factors',
        'management_application_identities','oauth_api_resources','saml_service_providers',
        'member_auth_factor_bindings','oauth_api_delegations','oidc_clients']
    LOOP
        EXECUTE format('ALTER TABLE %I ADD CHECK (uuid_extract_version(%I) IS NOT DISTINCT FROM 4)',
            t,CASE WHEN t='oidc_clients' THEN 'client_id' ELSE 'id' END);
    END LOOP;
END;
$$;
