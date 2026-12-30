-- Historical selections are not active assignments. The existing departure
-- audit events, employment evidence and Member restrictions remain intact.
DROP TABLE departed_api_scope_members, departed_application_admissions,
    departed_group_memberships, member_departures;

-- A secondary departure interrupts that binding's proofs, even after return.
ALTER TABLE member_auth_factor_bindings
    ADD COLUMN last_departure_revision bigint NOT NULL DEFAULT 0;

-- A released external credential remains addressable by its original ID.
-- A later verification creates a separate factor and binding. A delayed
-- request by factor ID can therefore refer only to its original binding.
ALTER TABLE authentication_factors ADD COLUMN released_order bigint
    CHECK (released_order IS NULL OR (type IN ('dingtalk','feishu') AND status='disabled'));

-- PostgreSQL shortens the generated name of this four-column constraint.
DO $$
DECLARE old_key name;
BEGIN
    SELECT conname INTO STRICT old_key FROM pg_constraint
    WHERE conrelid='authentication_factors'::regclass AND contype='u'
      AND pg_get_constraintdef(oid) LIKE 'UNIQUE NULLS NOT DISTINCT (type, organization_id, provider_id, subject)%';
    EXECUTE format('ALTER TABLE authentication_factors DROP CONSTRAINT %I',old_key);
END $$;
CREATE UNIQUE INDEX current_factor_subject
    ON authentication_factors (type,organization_id,provider_id,subject)
    NULLS NOT DISTINCT WHERE released_order IS NULL;
CREATE INDEX released_directory_subject
    ON authentication_factors (provider_id,subject,released_order)
    WHERE released_order IS NOT NULL;

DROP INDEX member_single_factor_type, member_feishu_source;
CREATE UNIQUE INDEX member_single_factor_type ON member_auth_factor_bindings (member_id,factor_type)
    WHERE factor_type IN ('password','phone') OR (factor_type='dingtalk' AND status='active');
CREATE UNIQUE INDEX member_feishu_source ON member_auth_factor_bindings (member_id,provider_id)
    WHERE factor_type='feishu' AND status='active';

-- Only the live DingTalk lookup cache reserves UserID and UnionID.
-- Keep every binding, its external subject and its original revocation.
DELETE FROM dingtalk_identities i USING member_auth_factor_bindings b, authentication_factors f
WHERE b.status='revoked' AND b.member_id=i.member_id AND b.provider_id=i.provider_id
  AND f.id=b.authentication_factor_id AND f.subject=i.union_id;
UPDATE authentication_factors f SET status='disabled',released_order=nextval('authentication_order')
FROM member_auth_factor_bindings b
WHERE f.id=b.authentication_factor_id AND b.status='revoked' AND b.factor_type IN ('dingtalk','feishu');

-- Keep callback credentials and concurrency checks independent of sign-in.
ALTER TABLE dingtalk_applications
    ADD COLUMN callback_revision bigint NOT NULL DEFAULT 0 CHECK (callback_revision >= 0),
    ADD COLUMN callback_ciphertext bytea,
    ADD CONSTRAINT dingtalk_callback_credentials CHECK ((callback_revision=0)=(callback_ciphertext IS NULL));

-- Recover a verified change notification even after process or ownership loss.
ALTER TABLE dingtalk_identities ADD COLUMN pending_directory_check boolean NOT NULL DEFAULT false;
CREATE INDEX dingtalk_pending_checks ON dingtalk_identities(provider_id,member_id) WHERE pending_directory_check;

-- Existing Feishu installations continue polling until explicitly enabled.
ALTER TABLE feishu_applications
    ADD COLUMN events_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN callback_revision bigint NOT NULL DEFAULT 0 CHECK (callback_revision >= 0),
    ADD COLUMN callback_ciphertext bytea,
    ADD CONSTRAINT feishu_callback_credentials CHECK ((callback_revision=0)=(callback_ciphertext IS NULL));

CREATE TABLE feishu_events (
    provider_id uuid NOT NULL REFERENCES feishu_applications(provider_id) ON DELETE CASCADE,
    event_id text NOT NULL,
    event_hash bytea NOT NULL,
    PRIMARY KEY (provider_id,event_id)
);

ALTER TABLE feishu_memberships
    ADD COLUMN event_revision bigint NOT NULL DEFAULT 0,
    ADD COLUMN last_event_ms bigint NOT NULL DEFAULT 0,
    ADD COLUMN pending_check text NOT NULL DEFAULT '' CHECK (pending_check IN ('','verify','departure'));
CREATE INDEX feishu_pending_checks ON feishu_memberships(attempted_at,binding_id) WHERE pending_check<>'';

-- Email is an attribute. Matching addresses carry no identity or authority.
DROP INDEX member_email_organization_address;

CREATE TABLE directory_profile_mappings (
    provider_id uuid PRIMARY KEY REFERENCES resource_ids(id),
    revision bigint NOT NULL CHECK (revision>0),
    work_fields text[] NOT NULL CHECK (work_fields <@ ARRAY['employeeId','jobTitle','department','employeeHireDate']),
    display_name_source text NOT NULL CHECK (display_name_source IN ('none','name','englishName')),
    email_source text NOT NULL CHECK (email_source IN ('none','email','enterpriseEmail'))
);

CREATE TABLE directory_profile_checks (
    binding_id uuid NOT NULL REFERENCES member_auth_factor_bindings(id),
    field text NOT NULL,
    mapping_revision bigint NOT NULL,
    started_at timestamptz NOT NULL,
    failure_reason text NOT NULL DEFAULT '',
    status text NOT NULL CHECK (status IN ('synced','unavailable','invalid')),
    PRIMARY KEY (binding_id,field)
);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 63;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 63);
