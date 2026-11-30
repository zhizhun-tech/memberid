-- Preserve revoked binding IDs while freeing the single DingTalk slot for an explicitly linked replacement.
ALTER TABLE member_auth_factor_bindings ADD COLUMN source_deleted boolean NOT NULL DEFAULT false CONSTRAINT binding_deleted_source_check CHECK (NOT source_deleted OR (factor_type IN ('dingtalk','feishu') AND status='revoked'));
DROP INDEX member_single_factor_type;
CREATE UNIQUE INDEX member_single_factor_type ON member_auth_factor_bindings (member_id, factor_type) WHERE factor_type <> 'feishu' AND NOT source_deleted;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 41) NOT VALID;
UPDATE memberid_schema SET version = 41;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
