ALTER TABLE dingtalk_applications
    ADD COLUMN username_source text NOT NULL DEFAULT 'none'
        CHECK (username_source IN ('none', 'jobNumber', 'email', 'enterpriseEmail')),
    ADD COLUMN reject_missing_username boolean NOT NULL DEFAULT false
        CHECK (NOT reject_missing_username OR username_source <> 'none');

ALTER TABLE feishu_applications
    ADD COLUMN username_source text NOT NULL DEFAULT 'none'
        CHECK (username_source IN ('none', 'jobNumber', 'email', 'enterpriseEmail')),
    ADD COLUMN reject_missing_username boolean NOT NULL DEFAULT false
        CHECK (NOT reject_missing_username OR username_source <> 'none');

ALTER TABLE feishu_memberships ADD COLUMN waiting text NOT NULL DEFAULT ''
    CHECK (waiting IN ('','acceptance','activation'));

ALTER TABLE management_application_identities ADD UNIQUE (organization_id,id);
CREATE TABLE application_directory_grants (
    organization_id uuid NOT NULL,
    identity_id uuid NOT NULL,
    provider_id uuid NOT NULL,
    provider_type text NOT NULL,
    access text NOT NULL CHECK (access IN ('search','provision')),
    PRIMARY KEY (identity_id,provider_id),
    FOREIGN KEY (organization_id,identity_id) REFERENCES management_application_identities(organization_id,id) ON DELETE CASCADE,
    FOREIGN KEY (provider_id,provider_type,organization_id) REFERENCES authentication_providers(id,type,organization_id)
);
INSERT INTO application_directory_grants
    SELECT i.organization_id,i.id,a.provider_id,'dingtalk','provision'
    FROM management_application_identities i JOIN dingtalk_applications a USING (organization_id)
    WHERE i.directory_provisioning;

-- Provider IDs outlive the connection. Retire grants in the deletion transaction.
CREATE FUNCTION retire_directory_grants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    WITH removed AS (DELETE FROM application_directory_grants WHERE provider_id=NEW.id RETURNING identity_id)
    UPDATE management_application_identities SET revision=revision+1 WHERE id IN (SELECT identity_id FROM removed);
    RETURN NEW;
END
$$;
CREATE TRIGGER retire_directory_grants AFTER UPDATE OF deleted_at ON authentication_providers
    FOR EACH ROW WHEN (NEW.deleted_at IS NOT NULL) EXECUTE FUNCTION retire_directory_grants();

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 56;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 56);
