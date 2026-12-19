-- A grant generation binds a token to a continuous capability. The directory
-- revision is for reviewed writes, independent of the token lifetime.
ALTER TABLE management_application_identities
    DROP COLUMN member_directory_read,
    ADD COLUMN member_lookup_grant uuid,
    ADD COLUMN member_enumeration_grant uuid,
    ADD COLUMN directory_revision bigint NOT NULL DEFAULT 0 CHECK (directory_revision >= 0),
    ADD COLUMN token_floor bigint NOT NULL DEFAULT 1,
    ADD CHECK (member_enumeration_grant IS NULL OR member_lookup_grant IS NOT NULL),
    ADD CHECK (token_floor BETWEEN 1 AND revision);

ALTER TABLE management_application_tokens
    -- NULL identifies a management token, including every pre-upgrade token.
    ADD COLUMN scim_scopes text[] CHECK (cardinality(scim_scopes) > 0),
    ADD COLUMN member_lookup_grant uuid,
    ADD COLUMN member_enumeration_grant uuid,
    ADD CHECK (member_enumeration_grant IS NULL OR member_lookup_grant IS NOT NULL);

-- The source inventory was computed before dropping the legacy field.
-- Keep a single immutable snapshot of all three dispositions for each pair.
-- A resolution consumes the review flag only. No token reads this table.
CREATE TABLE directory_grant_migrations (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    client_id uuid NOT NULL REFERENCES oidc_clients(client_id),
    source_version integer NOT NULL,
    snapshot jsonb NOT NULL,
    pending_review boolean NOT NULL,
    PRIMARY KEY (organization_id, client_id)
);

-- A disabled organization retains its choices. Tokens issued before the
-- disablement cannot become usable again after reactivation.
CREATE FUNCTION end_organization_application_tokens() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE management_application_identities SET revision=revision+1,token_floor=revision+1
    WHERE organization_id=NEW.id;
    RETURN NEW;
END
$$;
CREATE TRIGGER end_organization_application_tokens AFTER UPDATE OF status ON organizations
    FOR EACH ROW WHEN (OLD.status='enabled' AND NEW.status='disabled')
    EXECUTE FUNCTION end_organization_application_tokens();
