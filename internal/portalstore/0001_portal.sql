CREATE SCHEMA admin_portal;

CREATE TABLE admin_portal.schema_history (
    version integer PRIMARY KEY CHECK (version > 0),
    sql_sha256 bytea NOT NULL CHECK (octet_length(sql_sha256) = 32),
    settings_sha256 bytea NOT NULL CHECK (octet_length(settings_sha256) = 32),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    backup_id text,
    backup_sha256 text,
    CHECK ((backup_id IS NULL) = (backup_sha256 IS NULL))
);

CREATE TABLE admin_portal.logins (
    state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash) = 32),
    sealed bytea NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX logins_expiry ON admin_portal.logins (expires_at);

CREATE TABLE admin_portal.sessions (
    secret_hash bytea PRIMARY KEY CHECK (octet_length(secret_hash) = 32),
    grant_hash bytea NOT NULL UNIQUE CHECK (octet_length(grant_hash) = 32),
    logout_hash bytea NOT NULL CHECK (octet_length(logout_hash) = 32),
    sealed bytea NOT NULL,
    authenticated_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
    rotation_id uuid,
    rotating_since timestamptz,
    CHECK ((rotation_id IS NULL) = (rotating_since IS NULL)),
    CHECK (expires_at <= absolute_expires_at),
    CHECK (absolute_expires_at <= authenticated_at + interval '24 hours')
);
CREATE INDEX sessions_expiry ON admin_portal.sessions (expires_at);
CREATE INDEX sessions_logout ON admin_portal.sessions (logout_hash);

CREATE TABLE admin_portal.logout_receipts (
    event_hash bytea PRIMARY KEY CHECK (octet_length(event_hash) = 32),
    logout_hash bytea NOT NULL CHECK (octet_length(logout_hash) = 32),
    expires_at timestamptz NOT NULL
);
CREATE INDEX logout_receipts_expiry ON admin_portal.logout_receipts (expires_at);
CREATE INDEX logout_receipts_session ON admin_portal.logout_receipts (logout_hash);

CREATE TABLE admin_portal.revocations (
    id uuid PRIMARY KEY,
    sealed bytea NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX revocations_expiry ON admin_portal.revocations (expires_at);
