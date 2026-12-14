-- The released tables and their upgrade scripts retain the schema 52 codec.
-- Only evidence uses that decoder after the protocol tables have been drained.
CREATE FUNCTION resource_uuid(encoded text, prefix text) RETURNS uuid
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE WHEN encoded COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
                THEN encoded::uuid END
$$;

-- The stored expressions reference the old function by OID. Rebind them
-- to the live decoder after retirement and before accepting new grants.
ALTER TABLE authentication_sessions
    ALTER COLUMN authentication_factor_id SET EXPRESSION AS (resource_uuid(verification#>>'{factor,id}','af'));
ALTER TABLE oidc_grants
    ALTER COLUMN member_id SET EXPRESSION AS (resource_uuid(data->>'memberId','mbr')),
    ALTER COLUMN organization_id SET EXPRESSION AS (resource_uuid(data->>'organizationId','org')),
    ALTER COLUMN authentication_factor_id SET EXPRESSION AS (resource_uuid(data->>'factorId','af'));
ALTER TABLE account_link_requests
    ALTER COLUMN member_id SET EXPRESSION AS (resource_uuid(data->>'memberId','mbr')),
    ALTER COLUMN client_id SET EXPRESSION AS (resource_uuid(data->>'clientId','app'));

-- Project original digest inputs only for migrated receipts.
ALTER TABLE member_updates ADD COLUMN source_organization_id uuid, ADD COLUMN source_member_id uuid,
    ADD CHECK ((source_organization_id IS NULL)=(source_member_id IS NULL));
ALTER TABLE organization_enrollments ADD COLUMN source_factor_id uuid, ADD COLUMN source_binding_id uuid,
    ADD CHECK ((source_factor_id IS NULL)=(source_binding_id IS NULL));

DROP TRIGGER validate_binding_id ON member_auth_factor_bindings;
DROP FUNCTION check_new_binding_id();

-- Check names on upgraded databases can differ from fresh installations.
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT conrelid::regclass AS relation, conname FROM pg_constraint
        WHERE contype='c' AND connamespace='public'::regnamespace
        AND conrelid IN ('organizations'::regclass,'members'::regclass,'installation_identities'::regclass,
          'authentication_providers'::regclass,'authentication_factors'::regclass,
          'oauth_api_delegations'::regclass,'management_application_identities'::regclass,
          'oauth_api_resources'::regclass,'saml_service_providers'::regclass,'oidc_clients'::regclass,
          'authentication_requests'::regclass,'oidc_grants'::regclass,'console_logins'::regclass)
        AND pg_get_constraintdef(oid) LIKE '%uuid_extract_version(%7%'
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I',r.relation,r.conname);
    END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION resource_id(value uuid, prefix text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$ SELECT value::text $$;
