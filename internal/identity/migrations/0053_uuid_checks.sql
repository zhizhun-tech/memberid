-- Historical slots, including legacy binding UUIDs, stay permanently retired.
ALTER TABLE resource_ids ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 4 OR (retired AND (kind='binding' OR uuid_extract_version(id) IS NOT DISTINCT FROM 7)));
ALTER TABLE installation_identities ADD CHECK (uuid_extract_version(root_member_id) IS NOT DISTINCT FROM 4);

-- The referenced registrations and Members already require UUIDv4. Omitted
-- references are valid for direct login, account linking and console login.
ALTER TABLE authentication_requests ADD FOREIGN KEY (client_id) REFERENCES oidc_clients(client_id);
ALTER TABLE account_link_requests ADD FOREIGN KEY (client_id) REFERENCES oidc_clients(client_id);
ALTER TABLE console_logins ADD FOREIGN KEY (switch_member_id) REFERENCES members(id);

-- A grant can outlive its registration. Keep its original client and reject
-- other kinds of reservation, including SAML and unclassified legacy slots.
ALTER TABLE oidc_grants
    ADD CHECK (uuid_extract_version(client_id) IS NOT DISTINCT FROM 4),
    ADD COLUMN client_kind text GENERATED ALWAYS AS ('oidcApplication'::text) STORED,
    ADD FOREIGN KEY (client_id,client_kind) REFERENCES resource_ids(id,kind);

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
