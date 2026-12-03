-- Discard tokens already invalid under the schema 43 registration revision check.
DELETE FROM management_application_tokens t
USING management_application_identities i, oidc_clients c
WHERE t.identity_id=i.id AND i.client_id=c.client_id AND t.client_revision<>c.revision;

ALTER TABLE management_application_tokens DROP COLUMN client_revision;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 44) NOT VALID;
UPDATE memberid_schema SET version = 44;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
