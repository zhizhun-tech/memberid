-- An inventory credential covers only the sessions held when it was issued.
-- Revocation and the original authentication deadline remain on each session.
-- A shared factor may still serve other Members and factor-only clients.
ALTER TABLE authentication_sessions
    ADD COLUMN browser_signed_out_members uuid[] NOT NULL DEFAULT '{}';

CREATE TABLE browser_sign_ins (
    inventory_hash text NOT NULL,
    session_id uuid NOT NULL REFERENCES authentication_sessions(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (inventory_hash, session_id)
);
CREATE INDEX browser_sign_ins_session ON browser_sign_ins(session_id);
CREATE INDEX browser_sign_ins_expiry ON browser_sign_ins(expires_at);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 62;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 62);
