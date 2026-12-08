ALTER TABLE dingtalk_applications ADD COLUMN last_revocation_revision bigint NOT NULL DEFAULT 0 CHECK (last_revocation_revision >= 0);

CREATE TABLE dingtalk_provisioning_guards (
    namespace text COLLATE "C" NOT NULL REFERENCES dingtalk_applications(namespace) ON DELETE CASCADE,
    external_member_id text COLLATE "C" NOT NULL,
    departure_revision bigint NOT NULL DEFAULT 0 CHECK (departure_revision >= 0),
    verification_id uuid NOT NULL DEFAULT gen_random_uuid(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (namespace,external_member_id)
);
CREATE INDEX dingtalk_provisioning_expiry ON dingtalk_provisioning_guards (expires_at);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 46) NOT VALID;
UPDATE memberid_schema SET version = 46;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
