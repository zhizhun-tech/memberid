-- Operator-only references are created explicitly. Existing client names,
-- callbacks and system flags cannot identify an installation registration.
CREATE TABLE operator_client_registrations (
    registration_reference text PRIMARY KEY,
    issuer text NOT NULL,
    client_id uuid NOT NULL UNIQUE REFERENCES oidc_clients (client_id)
);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 59;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 59);
