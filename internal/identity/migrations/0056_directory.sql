ALTER TABLE dingtalk_applications
    ADD COLUMN username_source text NOT NULL DEFAULT 'none'
        CHECK (username_source IN ('none', 'jobNumber', 'email', 'enterpriseEmail')),
    ADD COLUMN reject_missing_username boolean NOT NULL DEFAULT false
        CHECK (NOT reject_missing_username OR username_source <> 'none');

ALTER TABLE feishu_applications
    ADD COLUMN username_source text NOT NULL DEFAULT 'none'
        CHECK (username_source IN ('none', 'jobNumber', 'email', 'enterpriseEmail')),
    ADD COLUMN reject_missing_username boolean NOT NULL DEFAULT false
        CHECK (NOT reject_missing_username OR username_source <> 'none');

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 56;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 56);
