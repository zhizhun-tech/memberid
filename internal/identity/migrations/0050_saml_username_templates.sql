ALTER TABLE saml_service_providers ADD CONSTRAINT saml_username_templates_object CHECK (
        NOT (data ? 'usernameTemplates') OR jsonb_typeof(data->'usernameTemplates') = 'object'
    );

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 50) NOT VALID;
UPDATE memberid_schema SET version = 50;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
