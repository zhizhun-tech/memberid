CREATE TABLE management_application_identities (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^aid_[0-9bcdfghjkmnpqrstvwxz]{27}$'),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    client_id text COLLATE "C" NOT NULL REFERENCES oidc_clients(client_id),
    assigned boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    UNIQUE (organization_id, client_id)
);

CREATE TABLE management_application_tokens (
    id uuid PRIMARY KEY,
    identity_id text COLLATE "C" NOT NULL REFERENCES management_application_identities(id),
    identity_revision bigint NOT NULL,
    client_revision bigint NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX management_application_tokens_expiry ON management_application_tokens(expires_at);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 43) NOT VALID;
UPDATE memberid_schema SET version = 43;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
