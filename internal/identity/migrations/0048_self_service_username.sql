ALTER TABLE organizations ADD COLUMN allow_self_service_username boolean NOT NULL DEFAULT false;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 48) NOT VALID;
UPDATE memberid_schema SET version = 48;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
