-- Older sessions may span multiple Members. Their grants retain their own
-- Member subjects; leave the original account identity unknown.
ALTER TABLE authentication_sessions ADD COLUMN account_member_id text COLLATE "C" REFERENCES members(id) ON DELETE SET NULL;
CREATE INDEX authentication_sessions_member ON authentication_sessions(account_member_id) WHERE account_member_id IS NOT NULL;
CREATE INDEX oidc_grants_member_sessions ON oidc_grants((data->>'memberId'), session_id);
CREATE INDEX oidc_grants_session ON oidc_grants(session_id);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 42) NOT VALID;
UPDATE memberid_schema SET version = 42;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
