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

-- Existing enrollments only approved the compatibility scope. New uses
-- allow a Member to decide. Online organization approvals cover intervals
-- in the same order as personal consent, including overlapping decisions.
ALTER TABLE oidc_application_enablements
    ADD COLUMN email_sharing text NOT NULL DEFAULT 'disabled'
        CHECK (email_sharing IN ('disabled','member','organization')),
    ADD COLUMN email_since bigint NOT NULL DEFAULT 0,
    ADD COLUMN email_approvals int8multirange NOT NULL DEFAULT '{}';
ALTER TABLE oidc_application_enablements
    ALTER COLUMN email_sharing SET DEFAULT 'member',
    ALTER COLUMN email_since SET DEFAULT nextval('authentication_order');

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 62;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 62);
