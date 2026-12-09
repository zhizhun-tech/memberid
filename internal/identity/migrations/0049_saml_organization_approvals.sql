ALTER TABLE saml_service_providers ADD COLUMN login_revision bigint NOT NULL DEFAULT 1 CHECK (login_revision > 0);
UPDATE saml_service_providers SET login_revision = revision;

CREATE TABLE saml_organization_approvals (
    service_provider_id text COLLATE "C" NOT NULL REFERENCES saml_service_providers(id),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    PRIMARY KEY (service_provider_id, organization_id)
);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 49) NOT VALID;
UPDATE memberid_schema SET version = 49;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
