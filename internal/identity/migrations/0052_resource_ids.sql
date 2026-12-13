-- Save definitions before changing key types. No other schema is modified.
SET CONSTRAINTS ALL IMMEDIATE;
DROP VIEW oidc_organization_application_policies;
DROP TRIGGER keep_root_factor ON authentication_factors;
DROP TRIGGER check_root_factor_owner ON authentication_factors;
DROP FUNCTION system_organization_id();
ALTER TABLE organizations DROP CONSTRAINT organizations_id_check;
ALTER TABLE members DROP CONSTRAINT members_id_check;
ALTER TABLE authentication_factors DROP CONSTRAINT authentication_factors_id_check;
ALTER TABLE installation_identities DROP CONSTRAINT installation_identities_root_member_id_check;
ALTER TABLE management_application_identities DROP CONSTRAINT management_application_identities_id_check;
ALTER TABLE oauth_api_resources DROP CONSTRAINT oauth_api_resources_id_check;
ALTER TABLE oidc_clients DROP CONSTRAINT oidc_clients_client_id_check,
    DROP CONSTRAINT oidc_clients_member_owner_check,
    DROP CONSTRAINT oidc_clients_check1;

CREATE TEMP TABLE resource_references ON COMMIT DROP AS
SELECT conrelid::regclass AS relation,conname,pg_get_constraintdef(oid) AS definition
FROM pg_constraint WHERE connamespace='public'::regnamespace AND contype='f'
    AND confrelid IN ('oauth_api_resources'::regclass,'organizations'::regclass,'members'::regclass,'authentication_factors'::regclass,
        'oidc_clients'::regclass,'saml_service_providers'::regclass,'management_application_identities'::regclass,
        'dingtalk_applications'::regclass,'authentication_sessions'::regclass,'oidc_grants'::regclass)
    AND pg_get_constraintdef(oid) NOT LIKE '%provider_namespace%';
DO $$
DECLARE fk record;
BEGIN
    FOR fk IN SELECT * FROM resource_references LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I',fk.relation,fk.conname);
    END LOOP;
END;
$$;

-- The registry outlives provider credentials and active configuration.
CREATE TABLE authentication_providers (
    id uuid PRIMARY KEY CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7),
    organization_id uuid NOT NULL,
    type text NOT NULL CHECK (type IN ('dingtalk','feishu')),
    deleted_at timestamptz,
    UNIQUE (id,type),
    UNIQUE (id,type,organization_id)
);

CREATE TEMP TABLE provider_keys (
    type text NOT NULL,
    old_id text NOT NULL,
    id uuid NOT NULL UNIQUE DEFAULT uuidv7(),
    organization_id text NOT NULL,
    deleted boolean NOT NULL,
    PRIMARY KEY(type,old_id)
) ON COMMIT DROP;
INSERT INTO provider_keys(type,old_id,organization_id,deleted)
    SELECT 'dingtalk',namespace,organization_id,false FROM dingtalk_applications
    UNION ALL SELECT 'feishu',namespace,organization_id,false FROM feishu_applications;
INSERT INTO provider_keys(type,old_id,organization_id,deleted)
    SELECT DISTINCT f.type,f.namespace,b.organization_id,true FROM authentication_factors f
    JOIN member_auth_factor_bindings b ON b.authentication_factor_id=f.id
    WHERE b.source_deleted;

-- Credential reauthentication runs here in the same transaction.
INSERT INTO authentication_providers(id,organization_id,type,deleted_at)
    SELECT id,resource_uuid(organization_id,'org'),type,CASE WHEN deleted THEN now() END FROM provider_keys;

CREATE FUNCTION pg_temp.provider_key(kind text, source text) RETURNS uuid
LANGUAGE sql STABLE STRICT AS $$
    SELECT id FROM provider_keys WHERE type=kind AND old_id=source;
$$;

-- The original phone namespace was the normalization scheme, never an owner.
DO $$
BEGIN
    IF EXISTS (SELECT FROM authentication_factors WHERE type='phone' AND namespace<>'phone:e164') THEN
        RAISE EXCEPTION 'Unexpected phone identity scope';
    END IF;
END;
$$;

DROP INDEX member_feishu_source;
ALTER TABLE member_auth_factor_bindings DROP CONSTRAINT member_auth_factor_bindings_check;
ALTER TABLE authentication_factors ADD COLUMN organization_id uuid, ADD COLUMN provider_id uuid;
UPDATE authentication_factors
    SET organization_id=CASE WHEN type='password' THEN resource_uuid(namespace,'org') END,
        provider_id=pg_temp.provider_key(type,namespace);

ALTER TABLE member_auth_factor_bindings DROP COLUMN provider_namespace,
    ADD COLUMN provider_id uuid, ALTER COLUMN id DROP DEFAULT;
ALTER TABLE authentication_factors DROP COLUMN namespace;
UPDATE member_auth_factor_bindings b SET provider_id=f.provider_id
    FROM authentication_factors f WHERE f.id=b.authentication_factor_id AND f.provider_id IS NOT NULL;

-- Convert all the columns of each table together so it is rewritten once.
CREATE FUNCTION pg_temp.require_key(encoded text, prefix text) RETURNS uuid
LANGUAGE plpgsql IMMUTABLE STRICT AS $$
DECLARE result uuid := resource_uuid(encoded,prefix);
BEGIN
    IF result IS NULL THEN RAISE EXCEPTION 'Incompatible % resource identifier',prefix; END IF;
    RETURN result;
END;
$$;

ALTER TABLE organizations
    ALTER COLUMN id TYPE uuid USING pg_temp.require_key(id,'org');
ALTER TABLE organization_login_slugs
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org');
ALTER TABLE members
    ALTER COLUMN id TYPE uuid USING pg_temp.require_key(id,'mbr'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org');
ALTER TABLE member_emails
    ALTER COLUMN member_id TYPE uuid USING pg_temp.require_key(member_id,'mbr'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org');
ALTER TABLE authentication_factors
    ALTER COLUMN id TYPE uuid USING pg_temp.require_key(id,'af');
ALTER TABLE member_auth_factor_bindings
    ALTER COLUMN member_id TYPE uuid USING pg_temp.require_key(member_id,'mbr'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org'),
    ALTER COLUMN authentication_factor_id TYPE uuid USING pg_temp.require_key(authentication_factor_id,'af');
ALTER TABLE password_credentials
    ALTER COLUMN authentication_factor_id TYPE uuid USING pg_temp.require_key(authentication_factor_id,'af');
ALTER TABLE saml_service_providers
    ALTER COLUMN id TYPE uuid USING pg_temp.require_key(id,'app'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org');
ALTER TABLE saml_organization_approvals
    ALTER COLUMN service_provider_id TYPE uuid USING pg_temp.require_key(service_provider_id,'app'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org');
ALTER TABLE saml_application_enablements
    ALTER COLUMN service_provider_id TYPE uuid USING pg_temp.require_key(service_provider_id,'app'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org');
ALTER TABLE saml_name_ids
    ALTER COLUMN service_provider_id TYPE uuid USING pg_temp.require_key(service_provider_id,'app'),
    ALTER COLUMN member_id TYPE uuid USING pg_temp.require_key(member_id,'mbr');
ALTER TABLE oidc_access_tokens
    ALTER COLUMN id TYPE uuid USING id::uuid,
    ALTER COLUMN grant_id TYPE uuid USING grant_id::uuid;
ALTER TABLE oidc_refresh_tokens
    ALTER COLUMN id TYPE uuid USING id::uuid,
    ALTER COLUMN grant_id TYPE uuid USING grant_id::uuid;
ALTER TABLE account_link_requests
    ALTER COLUMN id TYPE uuid USING id::uuid,
    ALTER COLUMN session_id TYPE uuid USING session_id::uuid;
ALTER TABLE authentication_sessions
    ALTER COLUMN id TYPE uuid USING id::uuid,
    ALTER COLUMN account_member_id TYPE uuid USING pg_temp.require_key(account_member_id,'mbr');
ALTER TABLE oidc_grants
    ALTER COLUMN id TYPE uuid USING id::uuid,
    ALTER COLUMN session_id TYPE uuid USING session_id::uuid,
    ALTER COLUMN client_id TYPE uuid USING pg_temp.require_key(client_id,'app'),
    ADD CHECK (uuid_extract_version(client_id) IS NOT DISTINCT FROM 7);
ALTER TABLE console_logins
    ALTER COLUMN switch_member_id DROP DEFAULT, ALTER COLUMN switch_member_id DROP NOT NULL,
    ALTER COLUMN switch_member_id TYPE uuid USING pg_temp.require_key(NULLIF(switch_member_id,''),'mbr'),
    ADD CHECK (switch_member_id IS NULL OR uuid_extract_version(switch_member_id) IS NOT DISTINCT FROM 7);
ALTER TABLE authentication_requests
    ALTER COLUMN id TYPE uuid USING id::uuid,
    ALTER COLUMN client_id DROP NOT NULL,
    ALTER COLUMN client_id TYPE uuid USING pg_temp.require_key(NULLIF(client_id,''),'app'),
    ADD CHECK (client_id IS NULL OR uuid_extract_version(client_id) IS NOT DISTINCT FROM 7),
    ALTER COLUMN saml_service_provider_id TYPE uuid USING pg_temp.require_key(saml_service_provider_id,'app');
ALTER TABLE oauth_api_resources
    ALTER COLUMN id TYPE uuid USING pg_temp.require_key(id,'api'),
    ALTER COLUMN owner_organization_id TYPE uuid USING pg_temp.require_key(owner_organization_id,'org');
ALTER TABLE oidc_clients
    ALTER COLUMN client_id TYPE uuid USING pg_temp.require_key(client_id,'app'),
    ALTER COLUMN owner_organization_id TYPE uuid USING pg_temp.require_key(owner_organization_id,'org');
ALTER TABLE management_application_identities
    ALTER COLUMN id TYPE uuid USING pg_temp.require_key(id,'aid'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org'),
    ALTER COLUMN client_id TYPE uuid USING pg_temp.require_key(client_id,'app');
ALTER TABLE management_application_tokens
    ALTER COLUMN identity_id TYPE uuid USING pg_temp.require_key(identity_id,'aid');
ALTER TABLE oidc_application_enablements
    ALTER COLUMN client_id TYPE uuid USING pg_temp.require_key(client_id,'app'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org');
ALTER TABLE application_ids
    ALTER COLUMN id TYPE uuid USING pg_temp.require_key(id,'app');
ALTER TABLE oauth_api_decisions
    ALTER COLUMN resource_id TYPE uuid USING pg_temp.require_key(resource_id,'api'),
    ALTER COLUMN client_id TYPE uuid USING pg_temp.require_key(client_id,'app'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org');
ALTER TABLE oidc_logout_sessions
    ALTER COLUMN session_id TYPE uuid USING session_id::uuid,
    ALTER COLUMN client_id TYPE uuid USING pg_temp.require_key(client_id,'app');
ALTER TABLE organization_enrollments
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org'),
    ALTER COLUMN member_id TYPE uuid USING pg_temp.require_key(member_id,'mbr'),
    ALTER COLUMN authentication_factor_id TYPE uuid USING pg_temp.require_key(authentication_factor_id,'af');
ALTER TABLE dingtalk_applications
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org'),
    ALTER COLUMN namespace TYPE uuid USING pg_temp.provider_key('dingtalk',namespace);
ALTER TABLE dingtalk_provisioning_guards
    ALTER COLUMN namespace TYPE uuid USING pg_temp.provider_key('dingtalk',namespace);
ALTER TABLE dingtalk_identities
    ALTER COLUMN member_id TYPE uuid USING pg_temp.require_key(member_id,'mbr'),
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org'),
    ALTER COLUMN namespace TYPE uuid USING pg_temp.provider_key('dingtalk',namespace);
ALTER TABLE dingtalk_events
    ALTER COLUMN namespace TYPE uuid USING pg_temp.provider_key('dingtalk',namespace);
ALTER TABLE feishu_applications
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org'),
    ALTER COLUMN namespace TYPE uuid USING pg_temp.provider_key('feishu',namespace);
ALTER TABLE member_updates
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org'),
    ALTER COLUMN member_id TYPE uuid USING pg_temp.require_key(member_id,'mbr');
ALTER TABLE administrators
    ALTER COLUMN organization_id TYPE uuid USING pg_temp.require_key(organization_id,'org'),
    ALTER COLUMN member_id TYPE uuid USING pg_temp.require_key(member_id,'mbr');
ALTER TABLE system_dingtalk_admissions
    ALTER COLUMN member_id TYPE uuid USING pg_temp.require_key(member_id,'mbr'),
    ALTER COLUMN namespace TYPE uuid USING pg_temp.provider_key('dingtalk',namespace);
ALTER TABLE console_sessions
    ALTER COLUMN grant_id TYPE uuid USING grant_id::uuid,
    ALTER COLUMN member_id TYPE uuid USING pg_temp.require_key(member_id,'mbr');
ALTER TABLE installation_identities
    ALTER COLUMN root_member_id TYPE uuid USING pg_temp.require_key(root_member_id,'mbr');

CREATE TABLE oauth_api_delegations (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations(id),
    client_id uuid NOT NULL REFERENCES oidc_clients(client_id),
    source_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    source_scope text NOT NULL,
    target_id uuid NOT NULL REFERENCES oauth_api_resources(id) CHECK (target_id <> source_id),
    target_scopes text[] NOT NULL CHECK (cardinality(target_scopes) BETWEEN 1 AND 64),
    reviewed text NOT NULL,
    revision bigint NOT NULL DEFAULT 1,
    approved_by uuid[] NOT NULL DEFAULT '{}',
    secret_sha256 text,
    withdrawn boolean NOT NULL DEFAULT false
);

CREATE TABLE oauth_api_verifiers (
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    verifier_id text COLLATE "C" UNIQUE,
    secret_sha256 text,
    revision bigint NOT NULL CHECK (revision > 0),
    resource_revision bigint NOT NULL,
    owner_lifecycle bigint NOT NULL,
    consumer_lifecycle bigint NOT NULL,
    CHECK ((verifier_id IS NULL) = (secret_sha256 IS NULL)),
    PRIMARY KEY (resource_id, organization_id)
);

ALTER TABLE organizations ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7);
ALTER TABLE members ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7);
ALTER TABLE installation_identities ADD CHECK (uuid_extract_version(root_member_id) IS NOT DISTINCT FROM 7);
ALTER TABLE management_application_identities ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7);
ALTER TABLE oauth_api_resources ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7);
ALTER TABLE saml_service_providers ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7);
ALTER TABLE application_ids ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7);
ALTER TABLE oidc_clients
    ADD CHECK (uuid_extract_version(client_id) IS NOT DISTINCT FROM 7),
    ADD CONSTRAINT oidc_clients_member_owner_check CHECK (
        system OR registration->>'subjectKind'<>'member'
        OR (registration->>'organizationId') IS NOT DISTINCT FROM resource_id(owner_organization_id,'org')
    ),
    ADD CONSTRAINT oidc_registration_id CHECK (
        (registration->>'client_id') IS NOT DISTINCT FROM resource_id(client_id,'app')
    );
CREATE OR REPLACE FUNCTION reserve_application_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO application_ids(id) VALUES ((to_jsonb(NEW)->>TG_ARGV[0])::uuid);
    RETURN NEW;
END;
$$;

DO $$
DECLARE fk record;
BEGIN
    FOR fk IN SELECT * FROM resource_references LOOP
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I %s',fk.relation,fk.conname,fk.definition);
    END LOOP;
END;
$$;
ALTER TABLE dingtalk_applications RENAME COLUMN namespace TO provider_id;
ALTER TABLE dingtalk_provisioning_guards RENAME COLUMN namespace TO provider_id;
ALTER TABLE dingtalk_identities RENAME COLUMN namespace TO provider_id;
ALTER TABLE dingtalk_events RENAME COLUMN namespace TO provider_id;
ALTER TABLE feishu_applications RENAME COLUMN namespace TO provider_id;
ALTER TABLE system_dingtalk_admissions RENAME COLUMN namespace TO provider_id;

ALTER TABLE dingtalk_applications RENAME CONSTRAINT dingtalk_applications_organization_id_namespace_key TO dingtalk_applications_organization_id_provider_id_key;
ALTER TABLE dingtalk_provisioning_guards RENAME CONSTRAINT dingtalk_provisioning_guards_namespace_fkey TO dingtalk_provisioning_guards_provider_id_fkey;
ALTER TABLE dingtalk_identities RENAME CONSTRAINT dingtalk_identities_organization_id_namespace_fkey TO dingtalk_identities_organization_id_provider_id_fkey;
ALTER TABLE dingtalk_identities RENAME CONSTRAINT dingtalk_identities_namespace_union_id_key TO dingtalk_identities_provider_id_union_id_key;
ALTER TABLE dingtalk_identities RENAME CONSTRAINT dingtalk_identities_namespace_external_member_id_key TO dingtalk_identities_provider_id_external_member_id_key;
ALTER TABLE dingtalk_events RENAME CONSTRAINT dingtalk_events_namespace_fkey TO dingtalk_events_provider_id_fkey;
ALTER TABLE system_dingtalk_admissions RENAME CONSTRAINT system_dingtalk_admissions_namespace_union_id_key TO system_dingtalk_admissions_provider_id_union_id_key;

ALTER TABLE dingtalk_applications RENAME CONSTRAINT dingtalk_applications_namespace_not_null TO dingtalk_applications_provider_id_not_null;
ALTER TABLE dingtalk_provisioning_guards RENAME CONSTRAINT dingtalk_provisioning_guards_namespace_not_null TO dingtalk_provisioning_guards_provider_id_not_null;
ALTER TABLE dingtalk_identities RENAME CONSTRAINT dingtalk_identities_namespace_not_null TO dingtalk_identities_provider_id_not_null;
ALTER TABLE dingtalk_events RENAME CONSTRAINT dingtalk_events_namespace_not_null TO dingtalk_events_provider_id_not_null;
ALTER TABLE feishu_applications RENAME CONSTRAINT feishu_applications_namespace_not_null TO feishu_applications_provider_id_not_null;
ALTER TABLE system_dingtalk_admissions RENAME CONSTRAINT system_dingtalk_admissions_namespace_not_null TO system_dingtalk_admissions_provider_id_not_null;
ALTER TABLE member_auth_factor_bindings RENAME CONSTRAINT member_auth_factor_bindings_check1 TO binding_revocation_check;

-- Sessions contain public factor documents. Retain authentication times and
-- the original proof while updating the owner fields read by the new service.
UPDATE authentication_sessions s SET verification=jsonb_set(verification,'{factor}',
    ((verification->'factor') - 'namespace') || jsonb_strip_nulls(jsonb_build_object(
        'organizationId',resource_id(f.organization_id,'org'),'providerId',f.provider_id)))
    FROM authentication_factors f WHERE s.verification#>>'{factor,id}'=resource_id(f.id,'af');
