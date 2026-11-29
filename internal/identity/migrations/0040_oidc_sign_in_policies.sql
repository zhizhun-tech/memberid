ALTER TABLE organizations ADD COLUMN oidc_external_allowed boolean NOT NULL DEFAULT true;
ALTER TABLE oidc_clients ADD COLUMN owner_blocked boolean NOT NULL DEFAULT false,
    ADD COLUMN owner_activation_id uuid;
ALTER TABLE oidc_application_enablements ADD COLUMN allow_sign_in boolean;

CREATE VIEW oidc_organization_application_policies AS
SELECT c.client_id, c.owner_organization_id AS organization_id,
       CASE WHEN c.owner_blocked THEN 'block' ELSE 'inherit' END AS policy,
       NOT c.owner_blocked AS allowed, c.owner_activation_id AS activation_id
FROM oidc_clients c WHERE NOT c.system AND c.registration->>'subjectKind' = 'member'
UNION ALL
SELECT e.client_id, e.organization_id,
       CASE e.allow_sign_in WHEN true THEN 'allow' WHEN false THEN 'block' ELSE 'inherit' END,
       coalesce(e.allow_sign_in, o.oidc_external_allowed), e.activation_id
FROM oidc_application_enablements e
JOIN oidc_clients c ON c.client_id=e.client_id AND c.published
JOIN organizations o ON o.id=e.organization_id;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 40) NOT VALID;
UPDATE memberid_schema SET version = 40;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
