-- Reserve subjects independently of OAuth clients and human identities.
ALTER TABLE resource_ids DROP CONSTRAINT resource_ids_kind_check;
ALTER TABLE resource_ids ADD CONSTRAINT resource_ids_kind_check CHECK (kind IN (
    'organization','member','authenticationFactor','applicationIdentity',
    'oidcApplication','samlServiceProvider','reservedApplication',
    'apiResource','provider','binding','apiDelegation','apiVerifier','memberGroup','apiVerifierPolicy',
    'logoutDestination','serviceAccount','serviceClient'));

CREATE TABLE service_accounts (
    id uuid PRIMARY KEY CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 4),
    resource_kind text NOT NULL DEFAULT 'serviceAccount' CHECK (resource_kind='serviceAccount'),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','retired')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    lifecycle_revision bigint NOT NULL DEFAULT 1 CHECK (lifecycle_revision BETWEEN 1 AND revision),
    client_id uuid UNIQUE,
    client_kind text NOT NULL DEFAULT 'serviceClient' CHECK (client_kind='serviceClient'),
    client_status text NOT NULL DEFAULT '' CHECK (client_status IN ('','active','disabled','retired')),
    client_revision bigint NOT NULL DEFAULT 0 CHECK (client_revision BETWEEN 0 AND revision),
    CHECK ((client_id IS NULL) = (client_status='') AND (client_id IS NULL) = (client_revision=0)),
    CHECK (status<>'retired' OR client_status IN ('','retired')),
    FOREIGN KEY (client_id,client_kind) REFERENCES resource_ids(id,kind),
    creation_key uuid NOT NULL,
    initial_name text NOT NULL,
    UNIQUE (organization_id, creation_key),
    UNIQUE (organization_id, id),
    FOREIGN KEY (id,resource_kind) REFERENCES resource_ids(id,kind) DEFERRABLE INITIALLY DEFERRED
);
CREATE TRIGGER keep_service_account BEFORE UPDATE ON service_accounts
    FOR EACH ROW WHEN (OLD.id IS DISTINCT FROM NEW.id OR OLD.organization_id IS DISTINCT FROM NEW.organization_id
        OR OLD.status = 'retired') EXECUTE FUNCTION protect_resource_id();
CREATE TRIGGER register_resource_id AFTER INSERT OR DELETE ON service_accounts
    FOR EACH ROW EXECUTE FUNCTION register_resource_id();

-- Preserve the exact order, descriptions, revisions and reviewed Member
-- grants. Existing APIs offered no application-only permissions.
UPDATE oauth_api_resources r
SET scopes=(SELECT jsonb_agg(item || '{"mode":"delegated"}'::jsonb ORDER BY pos)
            FROM jsonb_array_elements(r.scopes) WITH ORDINALITY AS s(item,pos));

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 60;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 60);
