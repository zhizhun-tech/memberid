-- End implicit external admission before normalizing the registration.
UPDATE oidc_grants g SET revoked_at = now()
FROM oidc_clients c
WHERE c.client_id = g.client_id AND NOT c.system AND c.registration->>'subjectKind' = 'member'
  AND g.revoked_at IS NULL
  AND ((coalesce(c.registration->>'organizationId', '') <> ''
        AND c.registration->>'organizationId' <> c.owner_organization_id)
       OR (coalesce(c.registration->>'organizationId', '') = ''
           AND g.data->>'organizationId' IS DISTINCT FROM c.owner_organization_id
           AND NOT EXISTS (SELECT 1 FROM oidc_application_enablements e
                           WHERE e.client_id = c.client_id AND e.organization_id = g.data->>'organizationId')));

UPDATE oidc_clients
SET enabled = enabled AND coalesce(registration->>'organizationId', '') = '',
    published = coalesce(registration->>'organizationId', '') = '',
    registration = registration || jsonb_build_object('organizationId', owner_organization_id),
    revision = revision + 1
WHERE NOT system AND registration->>'subjectKind' = 'member'
  AND registration->>'organizationId' IS DISTINCT FROM owner_organization_id;

ALTER TABLE oidc_clients ADD CONSTRAINT oidc_clients_member_owner_check CHECK (
        system OR registration->>'subjectKind' <> 'member'
        OR (registration->>'organizationId') IS NOT DISTINCT FROM owner_organization_id
    );

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 39) NOT VALID;
UPDATE memberid_schema SET version = 39;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
