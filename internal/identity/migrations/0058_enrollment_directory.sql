-- A token can only use the grant that was current at issuance. Existing
-- identities and tokens start without enrollment directory access.
ALTER TABLE management_application_identities ADD COLUMN enrollment_read_grant uuid;
ALTER TABLE management_application_tokens ADD COLUMN enrollment_read_grant uuid;

-- Group directory access has an independent grant for each organization and client.
ALTER TABLE management_application_identities ADD COLUMN group_directory_read_grant uuid;
ALTER TABLE management_application_tokens ADD COLUMN group_directory_read_grant uuid;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 58;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 58);
