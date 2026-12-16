ALTER TABLE management_application_identities
    ADD COLUMN member_directory_read boolean NOT NULL DEFAULT false;

ALTER TABLE organizations RENAME COLUMN name TO display_name;

ALTER TABLE resource_ids DROP CONSTRAINT resource_ids_kind_check;
ALTER TABLE resource_ids ADD CONSTRAINT resource_ids_kind_check CHECK (kind IN (
    'organization','member','authenticationFactor','applicationIdentity',
    'oidcApplication','samlServiceProvider','reservedApplication',
    'apiResource','provider','binding','apiDelegation','apiVerifier','memberGroup'));

CREATE TABLE member_groups (
    id uuid PRIMARY KEY CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 4),
    resource_kind text NOT NULL DEFAULT 'memberGroup' CHECK (resource_kind='memberGroup'),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 512),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    UNIQUE (organization_id,id),
    FOREIGN KEY (id,resource_kind) REFERENCES resource_ids(id,kind) DEFERRABLE INITIALLY DEFERRED
);
CREATE TRIGGER keep_resource_id BEFORE UPDATE OF id,organization_id ON member_groups
    FOR EACH ROW WHEN (OLD.id IS DISTINCT FROM NEW.id OR OLD.organization_id IS DISTINCT FROM NEW.organization_id)
    EXECUTE FUNCTION protect_resource_id();
CREATE TRIGGER register_resource_id AFTER INSERT OR DELETE ON member_groups
    FOR EACH ROW EXECUTE FUNCTION register_resource_id();

CREATE TABLE member_group_memberships (
    organization_id uuid NOT NULL,
    group_id uuid NOT NULL,
    member_id uuid NOT NULL,
    PRIMARY KEY (organization_id,group_id,member_id),
    FOREIGN KEY (organization_id,group_id) REFERENCES member_groups(organization_id,id) ON DELETE CASCADE,
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id)
);
CREATE INDEX member_group_memberships_by_member ON member_group_memberships (organization_id,member_id,group_id);

-- Each active use belongs to one organization. The resource registry
-- reserves application IDs across both protocols, including after retirement.
CREATE VIEW admission_uses AS
    SELECT c.client_id,p.organization_id,p.activation_id,c.display_name,'oidc'::text AS protocol,c.enabled,p.allowed
    FROM oidc_organization_application_policies p JOIN oidc_clients c USING(client_id)
    WHERE NOT c.system AND c.registration->>'subjectKind'='member' AND c.registration->'redirect_uris'->>0 IS NOT NULL
    UNION ALL
    SELECT s.id,u.organization_id,u.activation_id,coalesce(nullif(s.data->>'displayName',''),s.id::text),
           'saml',(s.data->>'enabled')::boolean,true
    FROM saml_service_providers s CROSS JOIN LATERAL (
        SELECT s.organization_id,NULL::uuid AS activation_id
        UNION ALL
        SELECT e.organization_id,e.activation_id FROM saml_application_enablements e
        WHERE e.service_provider_id=s.id AND s.data @> '{"published":true}'
    ) u WHERE s.retired_at IS NULL;

-- A missing policy allows all eligible Members. A selected policy can have
-- zero paths, including after the last selected group is removed.
CREATE TABLE member_admissions (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    client_id uuid NOT NULL REFERENCES resource_ids(id),
    selected boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 1),
    PRIMARY KEY (organization_id,client_id)
);
CREATE TABLE admission_members (
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL,
    member_id uuid NOT NULL,
    PRIMARY KEY (organization_id,client_id,member_id),
    FOREIGN KEY (organization_id,client_id) REFERENCES member_admissions ON DELETE CASCADE,
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id)
);
CREATE TABLE admission_groups (
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (organization_id,client_id,group_id),
    FOREIGN KEY (organization_id,client_id) REFERENCES member_admissions ON DELETE CASCADE,
    FOREIGN KEY (organization_id,group_id) REFERENCES member_groups(organization_id,id)
);
CREATE INDEX admission_groups_by_group ON admission_groups(organization_id,group_id);
CREATE VIEW admission_paths AS
    SELECT organization_id,client_id,member_id,NULL::uuid AS group_id FROM admission_members
    UNION ALL
    SELECT a.organization_id,a.client_id,m.member_id,a.group_id FROM admission_groups a
    JOIN member_group_memberships m USING (organization_id,group_id);

-- Browser-held requests can predate the choice of organization or Member.
-- Only a loss for the eventual subject invalidates an older request.
-- Keep that marker independent of the roster, which withdrawal clears.
ALTER TABLE oidc_clients ADD COLUMN admission_revision bigint NOT NULL DEFAULT 0;
CREATE TABLE admission_losses (
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL REFERENCES resource_ids(id),
    member_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    PRIMARY KEY (organization_id,client_id,member_id),
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id)
);

-- Group visibility has an independent lifetime and revision. An empty
-- list discloses no memberships and has no effect on sign-in admission.
CREATE TABLE oidc_group_visibility (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    client_id uuid NOT NULL REFERENCES oidc_clients(client_id),
    revision bigint NOT NULL CHECK (revision > 1),
    PRIMARY KEY (organization_id,client_id)
);
CREATE TABLE oidc_visible_groups (
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (organization_id,client_id,group_id),
    FOREIGN KEY (organization_id,client_id) REFERENCES oidc_group_visibility ON DELETE CASCADE,
    FOREIGN KEY (organization_id,group_id) REFERENCES member_groups(organization_id,id)
);
CREATE INDEX oidc_visible_groups_by_group ON oidc_visible_groups(organization_id,group_id);

CREATE TABLE console_action_confirmations (
    state_hash text PRIMARY KEY,
    session_hash text NOT NULL REFERENCES console_sessions(secret_hash) ON DELETE CASCADE,
    organization_id uuid NOT NULL REFERENCES organizations(id),
    action_hash bytea NOT NULL CHECK (octet_length(action_hash) = 32),
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    grant_id uuid REFERENCES oidc_grants(id) ON DELETE CASCADE,
    consumed_at timestamptz,
    CHECK (consumed_at IS NULL OR grant_id IS NOT NULL)
);
CREATE INDEX console_confirmations_by_session ON console_action_confirmations(session_hash,expires_at);
CREATE INDEX console_confirmations_expiry ON console_action_confirmations(expires_at);

-- A sign-in can serve several Members. Order new sign-ins and manual
-- eligibility changes without relying on wall clocks or rounded auth_time.
-- Pre-upgrade rows compare equal until the first change for that Member.
CREATE SEQUENCE authentication_order;
-- A pending SAML request may still be waiting for an organization choice.
ALTER TABLE saml_application_enablements ADD COLUMN enrollment_order bigint NOT NULL DEFAULT 0;
ALTER TABLE saml_application_enablements ALTER COLUMN enrollment_order SET DEFAULT nextval('authentication_order');
ALTER TABLE members ADD COLUMN sign_in_floor bigint NOT NULL DEFAULT 0;
ALTER TABLE authentication_sessions ADD COLUMN sign_in_order bigint NOT NULL DEFAULT 0;
ALTER TABLE authentication_sessions ALTER COLUMN sign_in_order SET DEFAULT nextval('authentication_order');

-- A shared sign-in can still serve other Members. Invalidate just this
-- Member's grants and require a newer sign-in, including on unblock.
CREATE FUNCTION revoke_member_access_on_block_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE oidc_grants SET revoked_at=clock_timestamp()
        WHERE member_id=OLD.id AND revoked_at IS NULL;
    NEW.sign_in_floor := nextval('authentication_order');
    RETURN NEW;
END
$$;
CREATE TRIGGER revoke_member_access_on_block_change BEFORE UPDATE OF manual_block ON members
    FOR EACH ROW WHEN (OLD.manual_block IS DISTINCT FROM NEW.manual_block)
    EXECUTE FUNCTION revoke_member_access_on_block_change();

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 54;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 54);
