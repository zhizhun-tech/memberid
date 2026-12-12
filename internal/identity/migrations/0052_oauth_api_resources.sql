CREATE TABLE oauth_api_resources (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^api_[0-9bcdfghjkmnpqrstvwxz]{27}$'),
    owner_organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    resource_uri text COLLATE "C" NOT NULL UNIQUE CHECK (octet_length(resource_uri) BETWEEN 1 AND 2048),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    scopes jsonb NOT NULL CHECK (jsonb_typeof(scopes) = 'array' AND jsonb_array_length(scopes) BETWEEN 1 AND 64),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0)
);
CREATE INDEX oauth_api_resources_owner ON oauth_api_resources(owner_organization_id, id);

CREATE TABLE oauth_evidence_audiences (
    uri text COLLATE "C" PRIMARY KEY
);

-- Keep known evidence recipients reserved, even after a client changes policy.
-- Longer identifiers cannot be registered as API resources.
INSERT INTO oauth_evidence_audiences(uri)
SELECT DISTINCT uri FROM (
    SELECT registration->>'evidenceAudience' AS uri FROM oidc_clients
    UNION ALL SELECT changes->>'evidenceAudience' FROM management_events WHERE action LIKE 'oidc.application.%'
    UNION ALL SELECT previous->>'evidenceAudience' FROM management_events WHERE action LIKE 'oidc.application.%'
) AS evidence WHERE octet_length(uri) BETWEEN 1 AND 2048;

CREATE TABLE oidc_logout_sessions (
    session_id text COLLATE "C" NOT NULL REFERENCES authentication_sessions(id) ON DELETE CASCADE,
    client_id text COLLATE "C" NOT NULL REFERENCES oidc_clients(client_id),
    subject text COLLATE "C" NOT NULL,
    destination_hash text NOT NULL,
    sid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    logout_id uuid NOT NULL DEFAULT gen_random_uuid(),
    logged_out_at timestamptz,
    next_attempt_at timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    PRIMARY KEY (session_id, client_id, subject, destination_hash)
);
CREATE INDEX oidc_logout_due ON oidc_logout_sessions(next_attempt_at) WHERE next_attempt_at IS NOT NULL;

CREATE TABLE oauth_api_verifiers (
    resource_id text COLLATE "C" NOT NULL REFERENCES oauth_api_resources(id),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    verifier_id text COLLATE "C" UNIQUE,
    secret_sha256 text,
    revision bigint NOT NULL CHECK (revision > 0),
    resource_revision bigint NOT NULL,
    owner_lifecycle bigint NOT NULL,
    consumer_lifecycle bigint NOT NULL,
    CHECK ((verifier_id IS NULL) = (secret_sha256 IS NULL)),
    PRIMARY KEY (resource_id, organization_id)
);

CREATE TABLE oauth_api_decisions (
    resource_id text COLLATE "C" NOT NULL REFERENCES oauth_api_resources(id),
    client_id text COLLATE "C" NOT NULL REFERENCES oidc_clients(client_id),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    authority text NOT NULL CHECK (authority IN ('resource', 'client', 'consumer')),
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    reviewed text NOT NULL,
    scopes text[] NOT NULL,
    preauthorized boolean NOT NULL CHECK (NOT preauthorized OR (authority = 'consumer' AND cardinality(scopes) > 0)),
    PRIMARY KEY (resource_id, client_id, organization_id, authority)
);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 52) NOT VALID;
UPDATE memberid_schema SET version = 52;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
