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

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 54;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 54);
