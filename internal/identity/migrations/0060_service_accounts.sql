-- Reserve subjects independently of OAuth clients and human identities.
ALTER TABLE resource_ids DROP CONSTRAINT resource_ids_kind_check;
ALTER TABLE resource_ids ADD CONSTRAINT resource_ids_kind_check CHECK (kind IN (
    'organization','member','authenticationFactor','applicationIdentity',
    'oidcApplication','samlServiceProvider','reservedApplication',
    'apiResource','provider','binding','apiDelegation','apiVerifier','memberGroup','apiVerifierPolicy',
    'logoutDestination','serviceAccount','serviceClient','trustBinding','serviceKey'));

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

-- Service authority is independent of directory and management authority.
ALTER TABLE management_application_identities
    ADD COLUMN service_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN service_revision bigint NOT NULL DEFAULT 0 CHECK (service_revision >= 0);

CREATE TABLE service_trust_bindings (
    id uuid PRIMARY KEY CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 4),
    resource_kind text NOT NULL DEFAULT 'trustBinding' CHECK (resource_kind='trustBinding'),
    organization_id uuid NOT NULL,
    identity_id uuid NOT NULL,
    account_id uuid NOT NULL,
    trusted boolean NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    UNIQUE (identity_id, account_id),
    FOREIGN KEY (organization_id, identity_id) REFERENCES management_application_identities(organization_id,id),
    FOREIGN KEY (organization_id, account_id) REFERENCES service_accounts(organization_id,id),
    FOREIGN KEY (id,resource_kind) REFERENCES resource_ids(id,kind) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX service_trust_by_account ON service_trust_bindings(account_id,identity_id);
CREATE TRIGGER register_resource_id AFTER INSERT OR DELETE ON service_trust_bindings
    FOR EACH ROW EXECUTE FUNCTION register_resource_id();

-- Once a client has a key record, a missing active key fails closed.
-- Public key material stays with its original registration.
CREATE TABLE service_keys (
    id uuid PRIMARY KEY CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 4),
    resource_kind text NOT NULL DEFAULT 'serviceKey' CHECK (resource_kind='serviceKey'),
    client_id uuid NOT NULL,
    client_kind text NOT NULL CHECK (client_kind IN ('oidcApplication','serviceClient')),
    public_key bytea NOT NULL UNIQUE,
    fingerprint text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    retire_at timestamptz,
    compromised boolean NOT NULL DEFAULT false,
    FOREIGN KEY (client_id,client_kind) REFERENCES resource_ids(id,kind),
    FOREIGN KEY (id,resource_kind) REFERENCES resource_ids(id,kind) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX service_keys_by_client ON service_keys(client_id,created_at,id);
CREATE UNIQUE INDEX service_keys_primary ON service_keys(client_id) WHERE retire_at IS NULL;
CREATE TRIGGER register_resource_id AFTER INSERT OR DELETE ON service_keys
    FOR EACH ROW EXECUTE FUNCTION register_resource_id();

CREATE TABLE service_assertions (
    client_id uuid NOT NULL REFERENCES resource_ids(id),
    assertion_digest bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (client_id,assertion_digest)
);
CREATE INDEX service_assertions_expiry ON service_assertions(expires_at);
ALTER TABLE management_application_tokens ADD COLUMN service_key_id uuid REFERENCES service_keys(id);
CREATE INDEX management_tokens_by_key ON management_application_tokens(service_key_id) WHERE service_key_id IS NOT NULL;

-- Resource and client decisions apply to the registration. Each consumer
-- approves that client locally and separately grants its own subjects.
-- Retain withdrawals so an old empty review cannot be used after a round trip.
CREATE TABLE service_grants (
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    recipient_id uuid NOT NULL,
    recipient_kind text NOT NULL,
    authority text NOT NULL,
    organization_id uuid NOT NULL REFERENCES organizations(id),
    permission text NOT NULL,
    approved boolean NOT NULL,
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (resource_id, recipient_id, authority, organization_id, permission),
    FOREIGN KEY (recipient_id, recipient_kind) REFERENCES resource_ids(id,kind),
    CHECK ((authority IN ('resource','client','consumer') AND recipient_kind IN ('oidcApplication','serviceClient'))
        OR (authority='subject' AND recipient_kind IN ('applicationIdentity','serviceAccount')))
);
CREATE INDEX service_grants_by_recipient ON service_grants(recipient_id,organization_id);

-- The caller's request ID makes lost responses recoverable. Only the
-- digest of the one-use challenge is persisted. Expiry is enforced on use.
CREATE TABLE service_enrollments (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    request_id uuid NOT NULL,
    administrator_id uuid NOT NULL REFERENCES members(id),
    display_name text NOT NULL,
    account_id uuid,
    review text NOT NULL,
    permissions jsonb NOT NULL,
    fingerprint text NOT NULL,
    public_key bytea NOT NULL,
    challenge_digest bytea,
    expires_at timestamptz NOT NULL DEFAULT (clock_timestamp()+interval '10 minutes'),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','cancelled','locked','activated')),
    key_id uuid REFERENCES service_keys(id),
    PRIMARY KEY (organization_id,request_id),
    FOREIGN KEY (organization_id,account_id) REFERENCES service_accounts(organization_id,id),
    CHECK ((status='activated')=(key_id IS NOT NULL)),
    CHECK (status<>'activated' OR account_id IS NOT NULL),
    CHECK ((status='pending')=(challenge_digest IS NOT NULL))
);

ALTER TABLE oauth_api_delegations ADD COLUMN service_actor jsonb;
ALTER TABLE oauth_api_delegations ADD CHECK (service_actor IS NULL OR secret_sha256 IS NULL);

-- A token digest locates the issuance record without retaining a bearer.
-- The same journal covers service actors on Member-authorized exchanges.
CREATE TABLE service_tokens (
    id uuid PRIMARY KEY,
    token_digest bytea NOT NULL UNIQUE,
    organization_id uuid NOT NULL REFERENCES organizations(id),
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    client_id uuid NOT NULL REFERENCES resource_ids(id),
    key_id uuid REFERENCES service_keys(id),
    actor_id uuid NOT NULL REFERENCES resource_ids(id),
    binding_id uuid REFERENCES service_trust_bindings(id),
    path_version text NOT NULL,
    permissions text[] NOT NULL,
    decisions jsonb NOT NULL,
    member_id uuid REFERENCES members(id),
    initiating_client_id uuid REFERENCES oidc_clients(client_id),
    source_id uuid REFERENCES oauth_api_resources(id),
    delegation_id uuid REFERENCES oauth_api_delegations(id),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (num_nonnulls(member_id,initiating_client_id,source_id,delegation_id) IN (0,4)),
    CHECK (expires_at>issued_at)
);
CREATE INDEX service_tokens_actor ON service_tokens(organization_id,actor_id,issued_at);

-- Preserve the exact order, descriptions, revisions and reviewed Member
-- grants. Existing APIs offered no application-only permissions.
UPDATE oauth_api_resources r
SET scopes=(SELECT jsonb_agg(item || '{"mode":"delegated"}'::jsonb ORDER BY pos)
            FROM jsonb_array_elements(r.scopes) WITH ORDINALITY AS s(item,pos));

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 60;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 60);
