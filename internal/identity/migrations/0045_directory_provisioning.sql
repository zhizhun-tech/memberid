ALTER TABLE management_application_identities ADD COLUMN directory_provisioning boolean NOT NULL DEFAULT false;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 45) NOT VALID;
UPDATE memberid_schema SET version = 45;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
