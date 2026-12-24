-- A singleton from schema 1 already has its browser key in secret_hash.
-- Account keys stay immutable because they bind the encrypted grants.
ALTER TABLE admin_portal.sessions
    ADD COLUMN browser_hash bytea CHECK (octet_length(browser_hash) = 32),
    ADD COLUMN active boolean NOT NULL DEFAULT true;

CREATE INDEX sessions_browser ON admin_portal.sessions ((coalesce(browser_hash,secret_hash)));
CREATE UNIQUE INDEX sessions_active ON admin_portal.sessions ((coalesce(browser_hash,secret_hash))) WHERE active;
