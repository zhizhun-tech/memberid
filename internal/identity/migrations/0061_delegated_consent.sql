-- Flush resource ID checks queued by earlier upgrade steps before ALTER.
-- Leave registration deferred for subsequent inserts in this transaction.
SET CONSTRAINTS oauth_api_resources_id_resource_kind_fkey IMMEDIATE;
SET CONSTRAINTS oauth_api_resources_id_resource_kind_fkey DEFERRED;

-- Keep a permanent ID reservation for references from historical grants.
-- Only purged registrations may have an empty definition.
ALTER TABLE oauth_api_resources
    ADD COLUMN recover_until timestamptz,
    ADD COLUMN restore_enabled boolean,
    ADD COLUMN purged_at timestamptz,
    DROP CONSTRAINT oauth_api_resources_scopes_check,
    ADD CHECK ((recover_until IS NULL) = (restore_enabled IS NULL)),
    ADD CHECK (NOT enabled OR recover_until IS NULL AND purged_at IS NULL),
    ADD CHECK (jsonb_typeof(scopes)='array' AND (
        (purged_at IS NULL AND jsonb_array_length(scopes) BETWEEN 1 AND 64)
        OR (purged_at IS NOT NULL AND scopes='[]' AND recover_until IS NULL
            AND resource_uri='api://'||id::text)));
CREATE INDEX oauth_api_recovery_deadlines ON oauth_api_resources(recover_until) WHERE recover_until IS NOT NULL;

-- Register each definition once. Removing and re-adding a name never
-- reconnects it to the approvals or signed tokens of a retired definition.
CREATE TABLE oauth_api_scope_identities (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    name text COLLATE "C" NOT NULL,
    retired boolean NOT NULL DEFAULT false
);
CREATE UNIQUE INDEX oauth_api_scope_active ON oauth_api_scope_identities(resource_id,name) WHERE NOT retired;

-- Keep the registration snapshot and its registry in the same statement.
-- Ignore caller IDs. Older schemas allowed unnamed entries, which have
-- no corresponding permission and must survive the upgrade unchanged.
CREATE FUNCTION assign_api_scope_ids() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.scopes='[]' THEN RETURN NEW; END IF;
    SELECT jsonb_agg(CASE WHEN jsonb_typeof(s->'name')='string' AND s->>'name'<>''
        THEN s || jsonb_build_object('id',coalesce(i.id,gen_random_uuid())) ELSE s END ORDER BY pos)
    INTO NEW.scopes
    FROM jsonb_array_elements(NEW.scopes) WITH ORDINALITY AS entry(s,pos)
    LEFT JOIN oauth_api_scope_identities i ON i.resource_id=NEW.id AND i.name=s->>'name' AND NOT i.retired;
    RETURN NEW;
END $$;
CREATE TRIGGER assign_api_scope_ids BEFORE INSERT OR UPDATE OF scopes ON oauth_api_resources
    FOR EACH ROW EXECUTE FUNCTION assign_api_scope_ids();

CREATE FUNCTION track_api_scope_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE oauth_api_scope_identities d SET retired=true
    WHERE resource_id=NEW.id AND NOT retired
      AND NOT EXISTS (SELECT FROM jsonb_array_elements(NEW.scopes) s WHERE s->>'name'=d.name);
    INSERT INTO oauth_api_scope_identities(id,resource_id,name)
    SELECT (s->>'id')::uuid,NEW.id,s->>'name' FROM jsonb_array_elements(NEW.scopes) s
    WHERE jsonb_typeof(s->'name')='string' AND s->>'name'<>''
    ON CONFLICT (resource_id,name) WHERE NOT retired DO NOTHING;
    RETURN NEW;
END $$;
CREATE TRIGGER record_api_scope_identity AFTER INSERT OR UPDATE OF scopes ON oauth_api_resources
    FOR EACH ROW EXECUTE FUNCTION track_api_scope_identity();

UPDATE oauth_api_resources SET scopes=scopes;

-- Resolve names only at the write boundary. A reader must use the IDs
-- saved with that decision, never rebind it to a new definition by name.
CREATE FUNCTION api_scope_ids(api uuid, names text[]) RETURNS uuid[] LANGUAGE sql STABLE AS $$
    SELECT ARRAY(SELECT i.id FROM unnest(names) WITH ORDINALITY AS input(local_name,pos)
        JOIN oauth_api_scope_identities i ON i.resource_id=api AND i.name=local_name AND NOT i.retired
        ORDER BY pos)
$$;

-- New and upgraded organizations both require administrator consent for
-- missing permissions. Existing consent retains its original coverage.
SET CONSTRAINTS organizations_id_resource_kind_fkey IMMEDIATE;
SET CONSTRAINTS organizations_id_resource_kind_fkey DEFERRED;
ALTER TABLE organizations
    ADD COLUMN api_consent_policy text NOT NULL DEFAULT 'administrators'
        CHECK (api_consent_policy IN ('administrators','members')),
    ADD COLUMN api_consent_revision bigint NOT NULL DEFAULT 1 CHECK (api_consent_revision>0);

ALTER TABLE oauth_api_decisions ADD COLUMN scope_ids uuid[],
    ADD COLUMN withdrawn_scope_ids uuid[] NOT NULL DEFAULT '{}',
    ADD COLUMN use_defaults boolean NOT NULL DEFAULT false CHECK (NOT use_defaults OR authority='resource');
-- Preserve earlier review keys. New decisions do not depend on creating
-- a client restriction or a static declaration before consumer approval.
UPDATE oauth_api_decisions SET binding_revision=coalesce(binding_revision,revision)
WHERE authority IN ('resource','client');
UPDATE oauth_api_decisions SET scope_ids=api_scope_ids(resource_id,scopes);
ALTER TABLE oauth_api_decisions ALTER COLUMN scope_ids SET NOT NULL;
-- An older empty consumer decision is an explicit withdrawal. Preserve
-- the boundary for the definitions that exist at upgrade.
UPDATE oauth_api_decisions d SET withdrawn_scope_ids=ARRAY(
    SELECT id FROM oauth_api_scope_identities i WHERE i.resource_id=d.resource_id AND NOT i.retired)
WHERE authority='consumer' AND cardinality(scope_ids)=0;
CREATE FUNCTION bind_api_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.scope_ids := api_scope_ids(NEW.resource_id,NEW.scopes);
    IF NEW.authority='consumer' AND TG_OP='UPDATE' THEN
        NEW.withdrawn_scope_ids := ARRAY(
            SELECT DISTINCT id FROM unnest(OLD.withdrawn_scope_ids || OLD.scope_ids) id
            WHERE id <> ALL(NEW.scope_ids) ORDER BY id);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER bind_api_decision BEFORE INSERT OR UPDATE OF scopes ON oauth_api_decisions
    FOR EACH ROW EXECUTE FUNCTION bind_api_decision();

ALTER TABLE oauth_api_delegations ADD COLUMN source_scope_id uuid REFERENCES oauth_api_scope_identities,
    ADD COLUMN target_scope_ids uuid[];
UPDATE oauth_api_delegations SET source_scope_id=(api_scope_ids(source_id,ARRAY[source_scope]))[1],
    target_scope_ids=api_scope_ids(target_id,target_scopes) WHERE NOT withdrawn;
CREATE FUNCTION bind_api_delegation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.source_scope_id := (api_scope_ids(NEW.source_id,ARRAY[NEW.source_scope]))[1];
    NEW.target_scope_ids := api_scope_ids(NEW.target_id,NEW.target_scopes);
    RETURN NEW;
END $$;
CREATE TRIGGER bind_api_delegation BEFORE INSERT ON oauth_api_delegations
    FOR EACH ROW EXECUTE FUNCTION bind_api_delegation();

ALTER TABLE service_grants ADD COLUMN scope_id uuid REFERENCES oauth_api_scope_identities;
UPDATE service_grants SET scope_id=(api_scope_ids(resource_id,ARRAY[permission]))[1] WHERE approved;

-- Direct, group and recovery choices refer to a single policy by their
-- existing composite foreign key. Retain the selected flag even if the
-- last group has already been removed.
ALTER TABLE oauth_api_scope_policies ADD COLUMN scope_id uuid REFERENCES oauth_api_scope_identities;
UPDATE oauth_api_scope_policies SET scope_id=(api_scope_ids(resource_id,ARRAY[scope]))[1];
ALTER TABLE oauth_api_scope_losses ADD COLUMN scope_id uuid REFERENCES oauth_api_scope_identities;
UPDATE oauth_api_scope_losses SET scope_id=(api_scope_ids(resource_id,ARRAY[scope]))[1];
CREATE FUNCTION bind_api_selection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.scope_id := (api_scope_ids(NEW.resource_id,ARRAY[NEW.scope]))[1];
    RETURN NEW;
END $$;
CREATE TRIGGER bind_api_selection BEFORE INSERT OR UPDATE OF selected ON oauth_api_scope_policies
    FOR EACH ROW EXECUTE FUNCTION bind_api_selection();
CREATE TRIGGER bind_api_loss BEFORE INSERT OR UPDATE OF revision ON oauth_api_scope_losses
    FOR EACH ROW EXECUTE FUNCTION bind_api_selection();

-- The original approval revisions and scope versions remain in force.
-- Historical credentials which have no active definition get no binding.
CREATE FUNCTION bind_existing_api_access(payload jsonb) RETURNS jsonb LANGUAGE sql STABLE AS $$
    SELECT jsonb_set(payload,'{apiAccess}',coalesce(jsonb_object_agg(a.key,a.value ||
        jsonb_build_object('scopeIds',coalesce((
            SELECT jsonb_object_agg(i.name,i.id) FROM oauth_api_scope_identities i
            WHERE i.resource_id::text=a.key AND NOT i.retired
              AND payload->'scopes' ? (a.key||'/'||i.name)
        ),'{}'::jsonb))),'{}'::jsonb))
    FROM jsonb_each(payload->'apiAccess') a
$$;

-- Decisions survive sign-out and grant retirement. Preserve intervals of
-- coverage so a later approval cannot revive an earlier credential.
CREATE TABLE oauth_personal_consents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    member_id uuid NOT NULL,
    scope_id uuid REFERENCES oauth_api_scope_identities(id),
    client_id uuid NOT NULL REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    recipient text COLLATE "C" NOT NULL,
    permission text COLLATE "C" NOT NULL,
    offline boolean NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    approved_order bigint NOT NULL,
    withdrawn_order bigint CHECK (withdrawn_order > approved_order),
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id)
);
CREATE UNIQUE INDEX oauth_personal_consent_active ON oauth_personal_consents
    (member_id,client_id,permission,recipient) WHERE withdrawn_order IS NULL AND scope_id IS NULL;
CREATE UNIQUE INDEX oauth_personal_api_consent_active ON oauth_personal_consents
    (member_id,client_id,scope_id) WHERE withdrawn_order IS NULL AND scope_id IS NOT NULL;
CREATE INDEX oauth_personal_consent_history ON oauth_personal_consents(member_id,client_id);

-- Only an explicit consumer approval participates. Keep organization and
-- personal writes in different database roles.
ALTER TABLE oauth_api_decisions ADD COLUMN offline_consent boolean NOT NULL DEFAULT false;
CREATE TABLE oauth_organization_consents (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    client_id uuid NOT NULL REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    scope_id uuid NOT NULL REFERENCES oauth_api_scope_identities(id),
    recipient text COLLATE "C" NOT NULL,
    permission text COLLATE "C" NOT NULL,
    offline boolean NOT NULL,
    approved_order bigint NOT NULL,
    withdrawn_order bigint CHECK (withdrawn_order > approved_order),
    PRIMARY KEY (organization_id,client_id,resource_id,permission,approved_order)
);

-- Existing online waivers confer no offline rights.
INSERT INTO oauth_organization_consents
SELECT d.organization_id,d.client_id,d.resource_id,i.id,r.resource_uri,d.resource_id::text||'/'||i.name,false,0,NULL
FROM oauth_api_decisions d JOIN oauth_api_resources r ON r.id=d.resource_id
JOIN oauth_api_scope_identities i ON i.resource_id=r.id AND i.id=ANY(d.scope_ids) AND NOT i.retired
WHERE d.authority='consumer' AND d.preauthorized;

CREATE FUNCTION track_organization_consent() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE boundary bigint := nextval('authentication_order');
BEGIN
    UPDATE oauth_organization_consents SET withdrawn_order=boundary
    WHERE organization_id=NEW.organization_id AND client_id=NEW.client_id AND resource_id=NEW.resource_id
      AND withdrawn_order IS NULL AND (NOT NEW.preauthorized OR offline<>NEW.offline_consent
          OR scope_id<>ALL(NEW.scope_ids));
    IF NEW.preauthorized THEN
        INSERT INTO oauth_organization_consents
        SELECT NEW.organization_id,NEW.client_id,NEW.resource_id,i.id,r.resource_uri,
               NEW.resource_id::text||'/'||i.name,NEW.offline_consent,boundary,NULL
        FROM oauth_api_resources r JOIN oauth_api_scope_identities i
          ON i.resource_id=r.id AND i.id=ANY(NEW.scope_ids) AND NOT i.retired
        WHERE r.id=NEW.resource_id AND NOT EXISTS (
            SELECT FROM oauth_organization_consents c WHERE c.organization_id=NEW.organization_id
            AND c.client_id=NEW.client_id AND c.resource_id=NEW.resource_id
            AND c.scope_id=i.id AND c.withdrawn_order IS NULL);
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER record_organization_consent AFTER INSERT OR UPDATE OF preauthorized,offline_consent,scopes
    ON oauth_api_decisions FOR EACH ROW WHEN (NEW.authority='consumer') EXECUTE FUNCTION track_organization_consent();

-- Classify under the old terms before stripping registration fields. Even a
-- narrowed credential came from an approval which ended at SSO logout.
UPDATE oidc_grants g SET revoked_at=statement_timestamp()
WHERE g.revoked_at IS NULL AND (g.data @> '{"sessionRefresh":true}'
    OR g.data->'scopes' ? 'offline_access'
    OR EXISTS (SELECT FROM oidc_refresh_tokens t WHERE t.grant_id=g.id)
    OR EXISTS (SELECT FROM oidc_clients c WHERE c.client_id=g.client_id AND
        (coalesce((c.registration->>'grantIdleMinutes')::int,0)<>0 OR
         coalesce((c.registration->>'grantMaxAgeMinutes')::int,0)<>0)));

-- Restart only affected interactions. Keep consumed codes as replay evidence.
UPDATE authentication_requests r SET expires_at=statement_timestamp()
WHERE r.protocol='oidc' AND r.consumed_at IS NULL AND r.expires_at>statement_timestamp()
    AND (r.data @> '{"sessionRefresh":true}' OR r.data->'scopes' ? 'offline_access'
         OR EXISTS (SELECT FROM oidc_clients c WHERE c.client_id=r.client_id AND
            (c.registration @> '{"sessionRefresh":true}' OR
             coalesce((c.registration->>'grantIdleMinutes')::int,0)<>0 OR
             coalesce((c.registration->>'grantMaxAgeMinutes')::int,0)<>0)));

UPDATE oidc_clients SET registration=registration-'grantIdleMinutes'-'grantMaxAgeMinutes'-'sessionRefresh',
    revision=revision+1,login_revision=revision+1
WHERE registration ?| ARRAY['grantIdleMinutes','grantMaxAgeMinutes','sessionRefresh'];

-- Remove spent verifiers only after classifying their grants. Authorization
-- code consumption and historical audit evidence remain independent.
DELETE FROM oidc_refresh_tokens WHERE consumed_at IS NOT NULL;
ALTER TABLE oidc_refresh_tokens DROP COLUMN consumed_at;
ALTER TABLE oidc_refresh_tokens ADD COLUMN expires_at timestamptz;
UPDATE oidc_refresh_tokens t SET expires_at=least(g.expires_at,g.absolute_expires_at,g.revoked_at)
    FROM oidc_grants g WHERE t.grant_id=g.id;
ALTER TABLE oidc_refresh_tokens ALTER COLUMN expires_at SET NOT NULL;
CREATE INDEX oidc_refresh_expiry ON oidc_refresh_tokens(expires_at);

-- Only surviving authorizations need new bindings. Preserve the original
-- evidence for earlier logout terms and consumed or expired credentials.
UPDATE authentication_requests SET data=bind_existing_api_access(data)
    WHERE protocol='oidc' AND jsonb_typeof(data->'apiAccess')='object'
      AND consumed_at IS NULL AND expires_at>statement_timestamp();
UPDATE oidc_grants SET data=bind_existing_api_access(data)
    WHERE jsonb_typeof(data->'apiAccess')='object' AND revoked_at IS NULL
      AND least(expires_at,absolute_expires_at)>statement_timestamp();
UPDATE oidc_access_tokens t SET data=bind_existing_api_access(t.data)
    FROM oidc_grants g WHERE t.grant_id=g.id AND jsonb_typeof(t.data->'apiAccess')='object'
      AND g.revoked_at IS NULL AND least(t.expires_at,g.expires_at,g.absolute_expires_at)>statement_timestamp();
DROP FUNCTION bind_existing_api_access(jsonb);

-- A challenge is scoped to one organization and one generation. Keep
-- retired IDs reserved without reserving the DNS name or retaining TXT.
CREATE TABLE organization_domains (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() CHECK (uuid_extract_version(id)=4),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    name text COLLATE "C" NOT NULL,
    challenge text,
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp()+interval '24 hours',
    verified_at timestamptz,
    suspended boolean NOT NULL DEFAULT false,
    review_revision bigint NOT NULL DEFAULT 0,
    review_challenge text,
    review_outcome text,
    CHECK (NOT suspended OR verified_at IS NOT NULL),
    retired_at timestamptz,
    CHECK ((challenge IS NOT NULL) = (verified_at IS NULL AND retired_at IS NULL))
);
CREATE UNIQUE INDEX organization_domain_claim ON organization_domains(organization_id,name)
    WHERE retired_at IS NULL;
CREATE UNIQUE INDEX organization_verified_domain ON organization_domains(name)
    WHERE verified_at IS NOT NULL AND retired_at IS NULL;
-- Legacy URIs are not proof of domain ownership.
CREATE TABLE oauth_api_domain_bindings (
    uri text COLLATE "C" PRIMARY KEY,
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    domain_id uuid NOT NULL REFERENCES organization_domains(id)
);
CREATE INDEX oauth_api_domain_references ON oauth_api_domain_bindings(domain_id);
CREATE INDEX oauth_api_resource_uris ON oauth_api_domain_bindings(resource_id);

-- A reserved name may be suspended. Include an unbound legacy primary only
-- when it has no binding at all, never as a bypass of a suspended binding.
CREATE VIEW oauth_api_active_uris AS
SELECT b.resource_id,b.uri FROM oauth_api_domain_bindings b
JOIN organization_domains d ON d.id=b.domain_id
WHERE NOT d.suspended AND d.retired_at IS NULL AND d.verified_at IS NOT NULL
UNION ALL
SELECT r.id,r.resource_uri FROM oauth_api_resources r
WHERE r.resource_uri LIKE 'https://%'
AND NOT EXISTS (SELECT FROM oauth_api_domain_bindings b WHERE b.uri=r.resource_uri);

-- Existing login requests carry login_revision. Only destinations added
-- after upgrade need a later lower bound for pending requests and codes.
ALTER TABLE oidc_clients ADD COLUMN redirect_revisions jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN publisher_domain_id uuid REFERENCES organization_domains(id);
ALTER TABLE saml_service_providers ADD COLUMN publisher_domain_id uuid REFERENCES organization_domains(id);
-- The identity role can read only the selected public name for an application.
CREATE VIEW application_publishers AS
SELECT a.application_id, a.protocol, a.organization_id, a.display_name, d.id AS domain_id,
       CASE WHEN NOT d.suspended THEN d.name END AS name
FROM (
    SELECT c.client_id AS application_id, 'OIDC' AS protocol, c.owner_organization_id AS organization_id,
           c.display_name, c.publisher_domain_id
    FROM oidc_clients c JOIN resource_ids r ON r.id=c.client_id
    WHERE NOT r.retired AND NOT c.system
    UNION ALL
    SELECT id AS application_id, 'SAML'::text AS protocol, organization_id,
           coalesce(data->>'displayName','') AS display_name, publisher_domain_id
    FROM saml_service_providers WHERE retired_at IS NULL
) a LEFT JOIN organization_domains d ON d.id=a.publisher_domain_id AND d.organization_id=a.organization_id
    AND d.verified_at IS NOT NULL AND d.retired_at IS NULL;

-- An ordinary OIDC registration includes its owner's local enrollment.
-- Preserve the exact activation, including the original NULL generation
-- referenced by existing codes, approvals and Member admission.
ALTER TABLE oidc_application_enablements
    ADD COLUMN owner_identity_id uuid,
    ADD FOREIGN KEY (organization_id,owner_identity_id)
        REFERENCES management_application_identities(organization_id,id),
    ALTER COLUMN activation_id DROP NOT NULL,
    ADD CHECK (activation_id IS NOT NULL OR owner_identity_id IS NOT NULL),
    ADD CHECK (owner_identity_id IS NULL OR allow_sign_in IS NOT NULL);

-- The schema 52 ID cutover forces immediate checks earlier in the same
-- transaction. Restore the normal ordering for the ID reservation trigger.
SET CONSTRAINTS management_application_identities_id_resource_kind_fkey DEFERRED;
INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision)
SELECT gen_random_uuid(),c.owner_organization_id,c.client_id,false,1
FROM oidc_clients c JOIN resource_ids r ON r.id=c.client_id
WHERE NOT c.system AND NOT r.retired AND c.registration->>'subjectKind'='member'
ON CONFLICT (organization_id,client_id) DO NOTHING;

INSERT INTO oidc_application_enablements(client_id,organization_id,owner_identity_id,allow_sign_in,activation_id)
SELECT c.client_id,c.owner_organization_id,i.id,NOT c.owner_blocked,c.owner_activation_id
FROM oidc_clients c JOIN resource_ids r ON r.id=c.client_id
JOIN management_application_identities i ON i.client_id=c.client_id AND i.organization_id=c.owner_organization_id
WHERE NOT c.system AND NOT r.retired AND c.registration->>'subjectKind'='member';

CREATE OR REPLACE VIEW oidc_organization_application_policies AS
SELECT e.client_id,e.organization_id,
       CASE WHEN e.allow_sign_in IS FALSE THEN 'block'
            WHEN e.owner_identity_id IS NULL AND e.allow_sign_in THEN 'allow'
            ELSE 'inherit' END AS policy,
       coalesce(e.allow_sign_in,o.oidc_external_allowed) AS allowed,e.activation_id
FROM oidc_application_enablements e JOIN oidc_clients c USING (client_id)
JOIN organizations o ON o.id=e.organization_id
WHERE NOT c.system AND c.registration->>'subjectKind'='member'
  AND CASE WHEN c.owner_organization_id=e.organization_id THEN e.owner_identity_id IS NOT NULL
           ELSE c.published AND e.owner_identity_id IS NULL END;
ALTER TABLE oidc_clients DROP COLUMN owner_blocked, DROP COLUMN owner_activation_id;

CREATE FUNCTION enroll_oidc_owner() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE subject_id uuid := gen_random_uuid();
BEGIN
    INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision)
    VALUES(subject_id,NEW.owner_organization_id,NEW.client_id,false,1);
    INSERT INTO oidc_application_enablements(client_id,organization_id,owner_identity_id,allow_sign_in)
    VALUES(NEW.client_id,NEW.owner_organization_id,subject_id,true);
    RETURN NEW;
END;
$$;
CREATE TRIGGER enroll_oidc_owner AFTER INSERT ON oidc_clients
    FOR EACH ROW WHEN (NOT NEW.system AND NEW.registration->>'subjectKind'='member')
    EXECUTE FUNCTION enroll_oidc_owner();

-- Preserve the effective disclosure of every existing use, including the
-- owner's uninterrupted enrollment. New enrollments get their own choices.
ALTER TABLE saml_application_enablements
    ADD COLUMN attributes text[] NOT NULL DEFAULT ARRAY['DisplayName','Email','OrganizationID'],
    ADD COLUMN disclosure_revision bigint NOT NULL DEFAULT nextval('authentication_order'),
    ADD COLUMN disclosure_floor bigint NOT NULL DEFAULT 0;
INSERT INTO saml_application_enablements(service_provider_id,organization_id,enrollment_order)
SELECT id,organization_id,0 FROM saml_service_providers WHERE retired_at IS NULL;
UPDATE saml_application_enablements e SET attributes=ARRAY(
    SELECT jsonb_array_elements_text(nullif(s.data->'attributes','null')) ORDER BY 1
) FROM saml_service_providers s WHERE s.id=e.service_provider_id;
UPDATE saml_service_providers SET data=data-'attributes' WHERE data ? 'attributes';

CREATE OR REPLACE VIEW admission_uses AS
    SELECT c.client_id,p.organization_id,p.activation_id,c.display_name,'oidc'::text AS protocol,c.enabled,p.allowed
    FROM oidc_organization_application_policies p JOIN oidc_clients c USING(client_id)
    WHERE NOT c.system AND c.registration->>'subjectKind'='member' AND c.registration->'redirect_uris'->>0 IS NOT NULL
    UNION ALL
    SELECT s.id,e.organization_id,CASE WHEN s.organization_id<>e.organization_id THEN e.activation_id END,
           coalesce(nullif(s.data->>'displayName',''),s.id::text),
           'saml',(s.data->>'enabled')::boolean,true
    FROM saml_service_providers s JOIN saml_application_enablements e ON e.service_provider_id=s.id
    WHERE s.retired_at IS NULL AND (s.organization_id=e.organization_id OR s.data @> '{"published":true}');

-- Retain a field's opaque identity after deletion. Its key is reusable.
CREATE TABLE member_fields (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() CHECK (uuid_extract_version(id)=4),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    field_key text COLLATE "C",
    label text,
    revision bigint NOT NULL DEFAULT 1,
    UNIQUE (organization_id,field_key),
    UNIQUE (id,organization_id),
    CHECK ((field_key IS NULL) = (label IS NULL))
);
CREATE TABLE member_field_values (
    field_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    member_id uuid NOT NULL,
    value text NOT NULL,
    revision bigint NOT NULL,
    PRIMARY KEY (field_id,member_id),
    FOREIGN KEY (field_id,organization_id) REFERENCES member_fields(id,organization_id),
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id) ON DELETE CASCADE
);
CREATE INDEX member_fields_by_member ON member_field_values(member_id);

-- A source is either a built-in key or a reference to a local field.
CREATE TABLE saml_attribute_mappings (
    service_provider_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    output text COLLATE "C" NOT NULL,
    operation text NOT NULL,
    source text NOT NULL,
    field_id uuid,
    second_source text NOT NULL,
    second_field_id uuid,
    argument text NOT NULL,
    PRIMARY KEY (service_provider_id,organization_id,output),
    FOREIGN KEY (service_provider_id,organization_id)
        REFERENCES saml_application_enablements(service_provider_id,organization_id) ON DELETE CASCADE,
    FOREIGN KEY (field_id,organization_id) REFERENCES member_fields(id,organization_id),
    FOREIGN KEY (second_field_id,organization_id) REFERENCES member_fields(id,organization_id)
);
CREATE INDEX saml_mapping_fields ON saml_attribute_mappings(organization_id,field_id);
CREATE INDEX saml_mapping_second_fields ON saml_attribute_mappings(organization_id,second_field_id);

CREATE TABLE member_work_profiles (
    member_id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    employee_id text NOT NULL,
    department text NOT NULL,
    job_title text NOT NULL,
    employee_hire_date timestamptz,
    revision bigint NOT NULL CHECK (revision > 0),
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id) ON DELETE CASCADE
);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 61;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 61);
