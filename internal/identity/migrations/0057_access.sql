-- Preserve the exact comparison values of outstanding requests and approvals.
ALTER TABLE oidc_clients
    ADD COLUMN login_revision bigint NOT NULL DEFAULT 1,
    ADD COLUMN recipient_revision bigint NOT NULL DEFAULT 1;
UPDATE oidc_clients SET login_revision=revision, recipient_revision=revision;
ALTER TABLE oidc_clients ADD CHECK (login_revision BETWEEN 1 AND revision),
    ADD CHECK (recipient_revision BETWEEN 1 AND revision);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 57;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 57);
