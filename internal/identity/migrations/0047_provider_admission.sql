ALTER TABLE dingtalk_applications ADD COLUMN auto_create_members boolean NOT NULL DEFAULT false;
ALTER TABLE feishu_applications ADD COLUMN auto_create_members boolean NOT NULL DEFAULT false;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 47) NOT VALID;
UPDATE memberid_schema SET version = 47;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
