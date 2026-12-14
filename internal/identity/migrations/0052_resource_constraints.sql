ALTER TABLE organization_login_slugs ADD CONSTRAINT organization_login_slugs_no_uuid
    CHECK (slug !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');

ALTER TABLE authentication_providers ADD FOREIGN KEY (organization_id) REFERENCES organizations(id);
ALTER TABLE system_dingtalk_admissions ADD FOREIGN KEY (provider_id) REFERENCES dingtalk_applications(provider_id) ON DELETE CASCADE;
ALTER TABLE authentication_factors
    ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7),
    ADD CHECK ((type='password')=(organization_id IS NOT NULL)),
    ADD CHECK ((type IN ('dingtalk','feishu'))=(provider_id IS NOT NULL)),
    ADD FOREIGN KEY (organization_id) REFERENCES organizations(id),
    ADD FOREIGN KEY (provider_id,type) REFERENCES authentication_providers(id,type),
    ADD UNIQUE (id,provider_id), ADD UNIQUE (id,organization_id),
    ADD UNIQUE NULLS NOT DISTINCT (type,organization_id,provider_id,subject);
ALTER TABLE member_auth_factor_bindings
    ADD COLUMN password_organization_id uuid GENERATED ALWAYS AS (CASE WHEN factor_type='password' THEN organization_id END) STORED,
    ADD CHECK ((factor_type IN ('dingtalk','feishu'))=(provider_id IS NOT NULL)),
    ADD FOREIGN KEY (authentication_factor_id,password_organization_id) REFERENCES authentication_factors(id,organization_id),
    ADD FOREIGN KEY (authentication_factor_id,provider_id) REFERENCES authentication_factors(id,provider_id),
    ADD FOREIGN KEY (provider_id,factor_type,organization_id) REFERENCES authentication_providers(id,type,organization_id);
-- Existing bindings may carry caller-assigned UUIDs. Keep them valid for
-- status changes and enforce the version only when assigning a new ID.
CREATE FUNCTION check_new_binding_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (TG_OP = 'INSERT' OR NEW.id IS DISTINCT FROM OLD.id)
        AND uuid_extract_version(NEW.id) IS DISTINCT FROM 7 THEN
        RAISE EXCEPTION 'A new binding requires a UUIDv7' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER validate_binding_id BEFORE INSERT OR UPDATE OF id ON member_auth_factor_bindings
    FOR EACH ROW EXECUTE FUNCTION check_new_binding_id();
ALTER TABLE oauth_api_delegations ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7);
CREATE UNIQUE INDEX member_feishu_source ON member_auth_factor_bindings (member_id,provider_id) WHERE factor_type='feishu';

ALTER TABLE dingtalk_applications
    ADD COLUMN provider_type text GENERATED ALWAYS AS ('dingtalk'::text) STORED,
    ADD FOREIGN KEY (provider_id,provider_type,organization_id) REFERENCES authentication_providers(id,type,organization_id);
ALTER TABLE feishu_applications
    ADD COLUMN provider_type text GENERATED ALWAYS AS ('feishu'::text) STORED,
    ADD FOREIGN KEY (provider_id,provider_type,organization_id) REFERENCES authentication_providers(id,type,organization_id);

CREATE FUNCTION register_authentication_provider() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        UPDATE authentication_providers SET deleted_at=now() WHERE id=OLD.provider_id;
        RETURN OLD;
    END IF;
    INSERT INTO authentication_providers(id,type,organization_id) VALUES(NEW.provider_id,TG_ARGV[0],NEW.organization_id);
    RETURN NEW;
END;
$$;
CREATE TRIGGER register_dingtalk_provider BEFORE INSERT OR DELETE ON dingtalk_applications
    FOR EACH ROW EXECUTE FUNCTION register_authentication_provider('dingtalk');
CREATE TRIGGER register_feishu_provider BEFORE INSERT OR DELETE ON feishu_applications
    FOR EACH ROW EXECUTE FUNCTION register_authentication_provider('feishu');

CREATE FUNCTION system_organization_id() RETURNS uuid LANGUAGE sql STABLE AS $$
    SELECT organization_id FROM organization_login_slugs WHERE slug='system';
$$;
CREATE OR REPLACE FUNCTION keep_root_factor() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.organization_id=system_organization_id() THEN
        RAISE EXCEPTION 'System root password identity is permanent' USING ERRCODE='23514';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER keep_root_factor BEFORE DELETE OR UPDATE OF id,type,organization_id,subject ON authentication_factors
    FOR EACH ROW WHEN (OLD.type='password' AND OLD.subject='root') EXECUTE FUNCTION keep_root_factor();

-- Bootstrap inserts the factor and binding in the same transaction.
CREATE OR REPLACE FUNCTION check_root_factor_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.organization_id=system_organization_id() AND NOT EXISTS (
        SELECT 1 FROM member_auth_factor_bindings b JOIN installation_identities i ON i.root_member_id=b.member_id
        WHERE b.organization_id=NEW.organization_id AND b.authentication_factor_id=NEW.id AND b.factor_type='password'
    ) THEN
        RAISE EXCEPTION 'System root username is reserved' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER check_root_factor_owner AFTER INSERT OR UPDATE ON authentication_factors
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.type='password' AND NEW.subject='root')
    EXECUTE FUNCTION check_root_factor_owner();


CREATE VIEW oidc_organization_application_policies AS
SELECT c.client_id, c.owner_organization_id AS organization_id,
       CASE WHEN c.owner_blocked THEN 'block' ELSE 'inherit' END AS policy,
       NOT c.owner_blocked AS allowed, c.owner_activation_id AS activation_id
FROM oidc_clients c WHERE NOT c.system AND c.registration->>'subjectKind' = 'member'
UNION ALL
SELECT e.client_id, e.organization_id,
       CASE e.allow_sign_in WHEN true THEN 'allow' WHEN false THEN 'block' ELSE 'inherit' END,
       coalesce(e.allow_sign_in, o.oidc_external_allowed), e.activation_id
FROM oidc_application_enablements e
JOIN oidc_clients c ON c.client_id=e.client_id AND c.published
JOIN organizations o ON o.id=e.organization_id;

-- OIDC and SAML share the immutable application ID registry. A withdrawal
-- records a consumer's choice only. It never authorizes access.
CREATE TABLE application_withdrawals (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    application_id uuid NOT NULL REFERENCES application_ids(id),
    PRIMARY KEY (organization_id,application_id)
);

-- Recover the last explicit consumer decision once. A current enrollment
-- takes precedence if the retained audit history is incomplete.
WITH decisions AS (
    SELECT id, organization_id, action, changes->>'enabled' AS enabled,
        CASE action WHEN 'oidc.application.enablement.update' THEN changes->>'clientId'
                    ELSE changes->>'id' END AS application_id
    FROM management_events
    WHERE action IN ('oidc.application.enablement.update','saml.serviceProvider.enablement.update')
), latest AS (
    SELECT DISTINCT ON (organization_id, action, application_id)
        resource_uuid(organization_id,'org') AS org, resource_uuid(application_id,'app') AS app, action, enabled
    FROM decisions
    ORDER BY organization_id, action, application_id, id DESC
)
INSERT INTO application_withdrawals(organization_id,application_id)
SELECT l.org,l.app FROM latest l JOIN organizations o ON o.id=l.org
WHERE l.enabled='false' AND (
    (l.action='oidc.application.enablement.update'
        AND EXISTS (SELECT 1 FROM oidc_clients c WHERE c.client_id=l.app)
        AND NOT EXISTS (SELECT 1 FROM oidc_application_enablements e WHERE e.client_id=l.app AND e.organization_id=l.org))
    OR (l.action='saml.serviceProvider.enablement.update'
        AND EXISTS (SELECT 1 FROM saml_service_providers s WHERE s.id=l.app)
        AND NOT EXISTS (SELECT 1 FROM saml_application_enablements e WHERE e.service_provider_id=l.app AND e.organization_id=l.org))
);

-- Scope source IDs to the owner or the lifetime of one enrollment.
ALTER TABLE oidc_clients ADD COLUMN authentication_policy jsonb;
ALTER TABLE oidc_application_enablements ADD COLUMN authentication_policy jsonb;
ALTER TABLE saml_service_providers ADD COLUMN authentication_policy jsonb;
ALTER TABLE saml_application_enablements ADD COLUMN authentication_policy jsonb;

-- The protocol documents remain immutable evidence of the original identity.
-- Stored projections keep lookups indexed without a second writable identity.
ALTER TABLE authentication_sessions
    ADD COLUMN authentication_factor_id uuid GENERATED ALWAYS AS
        (resource_uuid(verification#>>'{factor,id}','af')) STORED REFERENCES authentication_factors(id),
    ADD CHECK (verification#>>'{factor,id}' IS NULL OR authentication_factor_id IS NOT NULL);
CREATE INDEX authentication_sessions_factor ON authentication_sessions(authentication_factor_id)
    WHERE revoked_at IS NULL;

-- A binding belongs to exactly one Member and one factor. A factor-only
-- grant has neither a Member nor a binding. Older records can omit the binding.
ALTER TABLE member_auth_factor_bindings ADD UNIQUE (id,member_id,authentication_factor_id);
ALTER TABLE oidc_grants
    ADD COLUMN member_id uuid GENERATED ALWAYS AS (resource_uuid(data->>'memberId','mbr')) STORED REFERENCES members(id),
    ADD COLUMN organization_id uuid GENERATED ALWAYS AS (resource_uuid(data->>'organizationId','org')) STORED REFERENCES organizations(id),
    ADD COLUMN authentication_factor_id uuid GENERATED ALWAYS AS (resource_uuid(data->>'factorId','af')) STORED REFERENCES authentication_factors(id),
    ADD COLUMN binding_id uuid GENERATED ALWAYS AS (NULLIF(data->>'bindingId','')::uuid) STORED,
    ADD CHECK (NULLIF(data->>'memberId','') IS NULL OR member_id IS NOT NULL),
    ADD CHECK (NULLIF(data->>'organizationId','') IS NULL OR organization_id IS NOT NULL),
    ADD CHECK (NULLIF(data->>'factorId','') IS NULL OR authentication_factor_id IS NOT NULL),
    ADD CHECK (binding_id IS NULL OR (member_id IS NOT NULL AND authentication_factor_id IS NOT NULL)),
    ADD FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id),
    ADD FOREIGN KEY (binding_id,member_id,authentication_factor_id)
        REFERENCES member_auth_factor_bindings(id,member_id,authentication_factor_id);
DROP INDEX oidc_grants_member_sessions;
CREATE INDEX oidc_grants_member_sessions ON oidc_grants(member_id,session_id);
CREATE INDEX oidc_grants_organization_client ON oidc_grants(organization_id,client_id) WHERE revoked_at IS NULL;
CREATE INDEX oidc_grants_factor ON oidc_grants(authentication_factor_id) WHERE revoked_at IS NULL;

-- A grant can authorize multiple APIs. The immutable delegation owns its
-- downstream target, which is not a direct permission of the original client.
CREATE TABLE oidc_grant_api_resources (
    grant_id uuid NOT NULL REFERENCES oidc_grants(id) ON DELETE CASCADE,
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    PRIMARY KEY (grant_id,resource_id)
);
CREATE INDEX oidc_grant_api_resources_by_resource ON oidc_grant_api_resources(resource_id,grant_id);
ALTER TABLE oidc_grants ADD COLUMN delegation_id uuid REFERENCES oauth_api_delegations(id);
CREATE INDEX oidc_grants_by_delegation ON oidc_grants(delegation_id) WHERE delegation_id IS NOT NULL;
CREATE INDEX oauth_api_delegations_by_target ON oauth_api_delegations(target_id);

-- Claim the code and its grant ID in one update. The grant must exist at
-- commit, after the remaining issuance checks and token inserts succeed.
ALTER TABLE authentication_requests
    ADD COLUMN grant_id uuid UNIQUE REFERENCES oidc_grants(id) ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED,
    ADD CONSTRAINT authentication_requests_grant_check CHECK (
        grant_id IS NULL OR (protocol='oidc' AND code_hash IS NOT NULL AND consumed_at IS NOT NULL)
    );

-- Older code exchanges used the request ID as the grant ID. Link only
-- surviving pairs with a consumed code and the same client.
UPDATE authentication_requests q SET grant_id=g.id
FROM oidc_grants g
WHERE q.id=g.id AND q.client_id=g.client_id AND q.protocol='oidc'
    AND q.code_hash IS NOT NULL AND q.consumed_at IS NOT NULL;

ALTER TABLE account_link_requests
    ADD COLUMN member_id uuid GENERATED ALWAYS AS (resource_uuid(data->>'memberId','mbr')) STORED REFERENCES members(id),
    ADD COLUMN client_id uuid GENERATED ALWAYS AS (resource_uuid(data->>'clientId','app')) STORED,
    ADD CHECK (NULLIF(data->>'memberId','') IS NULL OR member_id IS NOT NULL),
    ADD CHECK (NULLIF(data->>'clientId','') IS NULL OR client_id IS NOT NULL);

-- Receipts retain their original digest. New writes name the format explicitly.
ALTER TABLE organization_enrollments ADD COLUMN request_hash_version smallint NOT NULL DEFAULT 1 CHECK (request_hash_version IN (1,2));
ALTER TABLE organization_enrollments ALTER COLUMN request_hash_version DROP DEFAULT;
ALTER TABLE member_updates ADD COLUMN request_hash_version smallint NOT NULL DEFAULT 1 CHECK (request_hash_version IN (1,2));
ALTER TABLE member_updates ALTER COLUMN request_hash_version DROP DEFAULT;

-- Keep audit evidence verbatim, including unknown historical references.
-- Only recognized IDs can contribute to a scoped lookup. No foreign keys:
-- event delivery may lag deletion of the referenced resource.
ALTER TABLE management_events
    ADD COLUMN organization_uuid uuid GENERATED ALWAYS AS (resource_uuid(organization_id,'org')) STORED,
    ADD COLUMN member_uuid uuid GENERATED ALWAYS AS (resource_uuid(member_id,'mbr')) STORED;
ALTER TABLE authentication_events
    ADD COLUMN organization_uuid uuid GENERATED ALWAYS AS (resource_uuid(organization_id,'org')) STORED,
    ADD COLUMN member_uuid uuid GENERATED ALWAYS AS (resource_uuid(member_id,'mbr')) STORED,
    ADD COLUMN client_uuid uuid GENERATED ALWAYS AS (resource_uuid(client_id,'app')) STORED;
DROP INDEX management_event_directory;
CREATE INDEX management_event_directory ON management_events(organization_uuid,id);
CREATE INDEX management_event_member ON management_events(member_uuid,id) WHERE member_uuid IS NOT NULL;
DROP INDEX authentication_event_organization;
CREATE INDEX authentication_event_organization ON authentication_events(organization_uuid,occurred_at,event_id);
CREATE INDEX authentication_event_member ON authentication_events(member_uuid,occurred_at,event_id) WHERE member_uuid IS NOT NULL;
CREATE INDEX authentication_event_client ON authentication_events(client_uuid,occurred_at,event_id) WHERE client_uuid IS NOT NULL;

CREATE TABLE saml_username_templates (
    service_provider_id uuid NOT NULL REFERENCES saml_service_providers(id),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    template text NOT NULL CHECK (length(template) <= 73 AND
        template COLLATE "C" ~ '^([A-Za-z0-9][A-Za-z0-9._-]*)?[{]username[}][A-Za-z0-9._-]*$'),
    PRIMARY KEY (service_provider_id, organization_id)
);
INSERT INTO saml_username_templates(service_provider_id,organization_id,template)
SELECT s.id,resource_uuid(t.key,'org'),
       CASE WHEN jsonb_typeof(t.value)='string' THEN t.value #>> '{}' END
FROM saml_service_providers s CROSS JOIN LATERAL jsonb_each(s.data->'usernameTemplates') t;
DO $$
BEGIN
    IF EXISTS (
        SELECT FROM saml_username_templates t JOIN saml_service_providers s ON s.id=t.service_provider_id
        WHERE s.retired_at IS NOT NULL OR (s.organization_id<>t.organization_id AND NOT EXISTS (
            SELECT FROM saml_application_enablements e
            WHERE e.service_provider_id=s.id AND e.organization_id=t.organization_id))
    ) THEN
        RAISE EXCEPTION 'SAML username template without an active owner or enrollment';
    END IF;
END;
$$;
UPDATE saml_service_providers SET data=data-'usernameTemplates' WHERE data ? 'usernameTemplates';
ALTER TABLE saml_service_providers DROP CONSTRAINT saml_username_templates_object,
    ADD CHECK (NOT data ? 'usernameTemplates');

-- The source client_id and member owner checks still apply at this point.
-- A missing login restriction must remain distinct from the client owner.
ALTER TABLE oidc_clients ADD COLUMN login_organization_id uuid REFERENCES organizations(id);
UPDATE oidc_clients SET login_organization_id=resource_uuid(registration->>'organizationId','org');
DO $$
BEGIN
    IF EXISTS (SELECT FROM oidc_clients WHERE NULLIF(registration->>'organizationId','') IS NOT NULL
               AND login_organization_id IS NULL) THEN
        RAISE EXCEPTION 'invalid OIDC login organization';
    END IF;
    IF EXISTS (SELECT FROM saml_service_providers
               WHERE data->>'id' <> resource_id(id,'app')
                  OR data->>'organizationId' <> resource_id(organization_id,'org')
                  OR data->>'entityId' <> entity_id) THEN
        RAISE EXCEPTION 'conflicting SAML registration identifiers';
    END IF;
END;
$$;
ALTER TABLE oidc_clients DROP CONSTRAINT oidc_registration_id,
    DROP CONSTRAINT oidc_clients_member_owner_check,
    ADD CONSTRAINT oidc_clients_member_owner_check CHECK (
        system OR registration->>'subjectKind'<>'member'
        OR login_organization_id IS NOT DISTINCT FROM owner_organization_id
    );
UPDATE oidc_clients SET registration=registration-'client_id'-'organizationId';
ALTER TABLE oidc_clients ADD CHECK (NOT registration ?| ARRAY['client_id','organizationId']);
UPDATE saml_service_providers SET data=data-'id'-'organizationId'-'entityId';
ALTER TABLE saml_service_providers ADD CHECK (NOT data ?| ARRAY['id','organizationId','entityId']);
