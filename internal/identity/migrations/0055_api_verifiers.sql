-- The existing apiVerifier reservation belongs to a Basic credential.
-- A policy has its own permanent identity across credential replacements.
ALTER TABLE resource_ids DROP CONSTRAINT resource_ids_kind_check;
ALTER TABLE resource_ids ADD CONSTRAINT resource_ids_kind_check CHECK (kind IN (
    'organization','member','authenticationFactor','applicationIdentity',
    'oidcApplication','samlServiceProvider','reservedApplication',
    'apiResource','provider','binding','apiDelegation','apiVerifier','memberGroup','apiVerifierPolicy'));

CREATE TABLE oauth_api_verifier_policies (
    id uuid PRIMARY KEY CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 4),
    resource_kind text NOT NULL DEFAULT 'apiVerifierPolicy' CHECK (resource_kind='apiVerifierPolicy'),
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    all_organizations boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    resource_revision bigint NOT NULL,
    owner_lifecycle bigint NOT NULL,
    revoked boolean NOT NULL DEFAULT false,
    CONSTRAINT verifier_policy_registration FOREIGN KEY (id,resource_kind) REFERENCES resource_ids(id,kind) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX verifier_policies_by_resource ON oauth_api_verifier_policies(resource_id,id);
CREATE TRIGGER keep_resource_id BEFORE UPDATE OF id,resource_id ON oauth_api_verifier_policies
    FOR EACH ROW WHEN (OLD.id IS DISTINCT FROM NEW.id OR OLD.resource_id IS DISTINCT FROM NEW.resource_id)
    EXECUTE FUNCTION protect_resource_id();
CREATE TRIGGER register_resource_id AFTER INSERT OR DELETE ON oauth_api_verifier_policies
    FOR EACH ROW EXECUTE FUNCTION register_resource_id();

CREATE TABLE oauth_api_verifier_organizations (
    policy_id uuid NOT NULL REFERENCES oauth_api_verifier_policies(id),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    consumer_lifecycle bigint NOT NULL,
    PRIMARY KEY (policy_id,organization_id)
);

-- Keep the credential IDs, digests and lifecycle snapshots in place. Move
-- revoked slots to the policy table without fabricating a credential.
ALTER TABLE oauth_api_verifiers ADD COLUMN policy_id uuid NOT NULL DEFAULT gen_random_uuid();
-- The schema 53 cutover forces immediate checks in the same transaction.
SET CONSTRAINTS verifier_policy_registration DEFERRED;
INSERT INTO oauth_api_verifier_policies(id,resource_id,display_name,revision,resource_revision,owner_lifecycle,revoked)
    SELECT policy_id,resource_id,organization_id::text,revision,resource_revision,owner_lifecycle,verifier_id IS NULL
    FROM oauth_api_verifiers;
INSERT INTO oauth_api_verifier_organizations(policy_id,organization_id,consumer_lifecycle)
    SELECT policy_id,organization_id,consumer_lifecycle FROM oauth_api_verifiers;
DELETE FROM oauth_api_verifiers WHERE verifier_id IS NULL;
ALTER TABLE oauth_api_verifiers
    DROP CONSTRAINT oauth_api_verifiers_pkey, DROP CONSTRAINT oauth_api_verifiers_verifier_id_key,
    DROP COLUMN resource_id, DROP COLUMN organization_id, DROP COLUMN revision,
    DROP COLUMN resource_revision, DROP COLUMN owner_lifecycle, DROP COLUMN consumer_lifecycle,
    ALTER COLUMN verifier_id SET NOT NULL, ALTER COLUMN secret_sha256 SET NOT NULL,
    ALTER COLUMN policy_id DROP DEFAULT,
    ADD FOREIGN KEY (policy_id) REFERENCES oauth_api_verifier_policies(id),
    ADD COLUMN retire_at timestamptz,
    ADD COLUMN last_used_at timestamptz,
    ADD PRIMARY KEY (verifier_id);
-- A verifier can have one primary and one retiring credential. The latter
-- expires at the database deadline even when no management write follows.
CREATE UNIQUE INDEX verifier_primary ON oauth_api_verifiers(policy_id) WHERE retire_at IS NULL;
CREATE UNIQUE INDEX verifier_retiring ON oauth_api_verifiers(policy_id) WHERE retire_at IS NOT NULL;

CREATE OR REPLACE FUNCTION register_verifier_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        IF (OLD.policy_id,OLD.verifier_id,OLD.secret_sha256) IS DISTINCT FROM
           (NEW.policy_id,NEW.verifier_id,NEW.secret_sha256) THEN
            RAISE EXCEPTION 'Immutable verifier credential' USING ERRCODE='23514';
        END IF;
    ELSIF TG_OP='DELETE' THEN
        UPDATE resource_ids SET retired=true WHERE id=OLD.verifier_id AND NOT retired;
    ELSE
        INSERT INTO resource_ids(id,kind) VALUES(NEW.verifier_id,NEW.verifier_kind);
    END IF;
    RETURN NULL;
END;
$$;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 55;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 55);
