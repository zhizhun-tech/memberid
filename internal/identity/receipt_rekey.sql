-- A missing or wrong-kind assignment must abort the upgrade, even for an
-- unkeyed enrollment. Keep source identities as evidence only.
CREATE TEMP TABLE rekeyed_enrollments ON COMMIT DROP AS
SELECT e.idempotency_key, e.request_hash, e.request_hash_version, e.created_at,
       o.target_id AS organization_id, m.target_id AS member_id,
       b.target_id AS binding_id, f.target_id AS authentication_factor_id,
       e.organization_id AS source_organization_id, e.member_id AS source_member_id,
       e.binding_id AS source_binding_id, e.authentication_factor_id AS source_factor_id
FROM organization_enrollments e
LEFT JOIN receipt_assignments o ON o.kind='organization' AND o.source_id=e.organization_id
LEFT JOIN receipt_assignments m ON m.kind='member' AND m.source_id=e.member_id
LEFT JOIN member_auth_factor_bindings link ON link.id=e.binding_id AND link.member_id=e.member_id
    AND link.organization_id=e.organization_id AND link.authentication_factor_id=e.authentication_factor_id
LEFT JOIN receipt_assignments b ON b.kind='binding' AND b.source_id=link.id
LEFT JOIN receipt_assignments f ON f.kind='authenticationFactor' AND f.source_id=e.authentication_factor_id;

ALTER TABLE rekeyed_enrollments
    ADD PRIMARY KEY (organization_id), ADD UNIQUE (idempotency_key),
    ALTER COLUMN member_id SET NOT NULL, ALTER COLUMN binding_id SET NOT NULL,
    ALTER COLUMN authentication_factor_id SET NOT NULL;

-- Schema 38's pre-renaming hash inputs and the schema 52 snapshot are
-- independent evidence. Neither is derived from today's Member profile.
CREATE TEMP TABLE rekeyed_member_updates ON COMMIT DROP AS
SELECT u.id, u.request_hash, u.request_hash_version, u.created_at, u.response,
       u.original_organization_id, u.original_member_id,
       o.target_id AS organization_id, m.target_id AS member_id,
       u.organization_id AS source_organization_id, u.member_id AS source_member_id
FROM member_updates u
LEFT JOIN receipt_assignments o ON o.kind='organization' AND o.source_id=u.organization_id
LEFT JOIN receipt_assignments m ON m.kind='member' AND m.source_id=u.member_id;

ALTER TABLE rekeyed_member_updates
    ADD PRIMARY KEY (id), ALTER COLUMN organization_id SET NOT NULL, ALTER COLUMN member_id SET NOT NULL,
    ADD CHECK ((original_organization_id IS NULL) = (original_member_id IS NULL)),
    ADD CHECK (response->>'organizationId' IS NOT DISTINCT FROM resource_id(source_organization_id,'org')
           AND response->>'memberId' IS NOT DISTINCT FROM resource_id(source_member_id,'mbr')
           AND response#>>'{member,organizationId}' IS NOT DISTINCT FROM response->>'organizationId'
           AND response#>>'{member,id}' IS NOT DISTINCT FROM response->>'memberId'
           AND (NOT (response ? 'id') OR response->>'id' IS NOT DISTINCT FROM id::text));
