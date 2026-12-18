-- Preserve the exact comparison values of outstanding requests and approvals.
ALTER TABLE oidc_clients
    ADD COLUMN login_revision bigint NOT NULL DEFAULT 1,
    ADD COLUMN recipient_revision bigint NOT NULL DEFAULT 1;
UPDATE oidc_clients SET login_revision=revision, recipient_revision=revision;
ALTER TABLE oidc_clients ADD CHECK (login_revision BETWEEN 1 AND revision),
    ADD CHECK (recipient_revision BETWEEN 1 AND revision);

ALTER TABLE resource_ids DROP CONSTRAINT resource_ids_kind_check;
ALTER TABLE resource_ids ADD CONSTRAINT resource_ids_kind_check CHECK (kind IN (
    'organization','member','authenticationFactor','applicationIdentity',
    'oidcApplication','samlServiceProvider','reservedApplication',
    'apiResource','provider','binding','apiDelegation','apiVerifier','memberGroup','apiVerifierPolicy',
    'logoutDestination'));

CREATE TABLE oidc_private_logout_destinations (
    id uuid PRIMARY KEY CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 4),
    resource_kind text NOT NULL DEFAULT 'logoutDestination' CHECK (resource_kind='logoutDestination'),
    hostname text NOT NULL,
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    networks cidr[] NOT NULL CHECK (cardinality(networks) BETWEEN 1 AND 64),
    enabled boolean NOT NULL,
    note text NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision>0),
    UNIQUE (hostname,port),
    FOREIGN KEY (id,resource_kind) REFERENCES resource_ids(id,kind) DEFERRABLE INITIALLY DEFERRED
);
CREATE TRIGGER keep_resource_id BEFORE UPDATE OF id ON oidc_private_logout_destinations
    FOR EACH ROW WHEN (OLD.id IS DISTINCT FROM NEW.id) EXECUTE FUNCTION protect_resource_id();
CREATE TRIGGER register_resource_id AFTER INSERT OR DELETE ON oidc_private_logout_destinations
    FOR EACH ROW EXECUTE FUNCTION register_resource_id();

-- An edit revision is not a new authorization boundary. Start at the exact
-- prior revision so that stale reviews and verifier policies remain stale.
ALTER TABLE oauth_api_resources ADD COLUMN access_revision bigint NOT NULL DEFAULT 1;
UPDATE oauth_api_resources SET access_revision=revision;
ALTER TABLE oauth_api_resources ADD CHECK (access_revision BETWEEN 1 AND revision);

-- An uninterrupted approval keeps its original binding. Version zero
-- represents every permission already in force at upgrade time.
ALTER TABLE oauth_api_decisions
    ADD COLUMN binding_revision uuid,
    ADD COLUMN decision_version bigint NOT NULL DEFAULT 0 CHECK (decision_version>=0),
    ADD COLUMN scope_versions jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(scope_versions)='object'),
    ADD COLUMN consent_version bigint NOT NULL DEFAULT 0 CHECK (consent_version BETWEEN 0 AND decision_version);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 57;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 57);
