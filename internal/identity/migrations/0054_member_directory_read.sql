ALTER TABLE management_application_identities
    ADD COLUMN member_directory_read boolean NOT NULL DEFAULT false;

ALTER TABLE organizations RENAME COLUMN name TO display_name;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 54;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 54);
