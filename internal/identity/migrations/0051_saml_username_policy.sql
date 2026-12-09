-- Absence means Username is required, including for all earlier registrations.
ALTER TABLE saml_service_providers ADD CONSTRAINT saml_allow_missing_username_boolean CHECK (
        NOT (data ? 'allowMissingUsername') OR jsonb_typeof(data->'allowMissingUsername') = 'boolean'
    );

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 51) NOT VALID;
UPDATE memberid_schema SET version = 51;
ALTER TABLE memberid_schema VALIDATE CONSTRAINT memberid_schema_version_check;
