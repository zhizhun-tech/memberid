-- Registration is independent of eligibility. A disabled organization, blocked
-- Member or unassigned application identity can return with its original ID.
CREATE TABLE resource_ids (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN (
        'organization','member','authenticationFactor','applicationIdentity',
        'oidcApplication','samlServiceProvider','reservedApplication',
        'apiResource','provider','binding','apiDelegation','apiVerifier')),
    retired boolean NOT NULL DEFAULT false,
    UNIQUE (id,kind),
    CHECK (kind <> 'reservedApplication' OR retired),
    -- Older bindings can contain caller-assigned UUIDs of any version.
    CHECK (kind = 'binding' OR uuid_extract_version(id) IS NOT DISTINCT FROM
        CASE WHEN kind='apiVerifier' THEN 4 ELSE 7 END)
);

-- Schema 52 stored the verifier's public spelling. Reject aliases before
-- converting it so the upgrade never changes a presented credential ID.
ALTER TABLE oauth_api_verifiers ADD CONSTRAINT canonical_verifier_id
    CHECK (verifier_id ~ '^_verify\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$');
ALTER TABLE oauth_api_verifiers DROP CONSTRAINT canonical_verifier_id;
ALTER TABLE oauth_api_verifiers
    ALTER COLUMN verifier_id TYPE uuid USING split_part(verifier_id,'.',2)::uuid,
    ADD COLUMN verifier_kind text NOT NULL DEFAULT 'apiVerifier' CHECK (verifier_kind='apiVerifier');

-- UNION ALL is deliberate. Never pick a winner for a cross-kind collision.
INSERT INTO resource_ids(id,kind,retired)
    SELECT id,'organization',false FROM organizations
    UNION ALL SELECT id,'member',false FROM members
    UNION ALL SELECT id,'authenticationFactor',false FROM authentication_factors
    UNION ALL SELECT id,'applicationIdentity',false FROM management_application_identities
    UNION ALL SELECT client_id,'oidcApplication',false FROM oidc_clients
    UNION ALL SELECT id,'samlServiceProvider',retired_at IS NOT NULL FROM saml_service_providers
    UNION ALL SELECT id,'apiResource',false FROM oauth_api_resources
    UNION ALL SELECT id,'provider',deleted_at IS NOT NULL FROM authentication_providers
    UNION ALL SELECT id,'binding',status='revoked' FROM member_auth_factor_bindings
    UNION ALL SELECT id,'apiDelegation',withdrawn FROM oauth_api_delegations
    UNION ALL SELECT verifier_id,'apiVerifier',false FROM oauth_api_verifiers WHERE verifier_id IS NOT NULL
    UNION ALL SELECT id,'reservedApplication',true FROM application_ids a
        WHERE NOT EXISTS (SELECT FROM oidc_clients WHERE client_id=a.id)
          AND NOT EXISTS (SELECT FROM saml_service_providers WHERE id=a.id)
    UNION ALL SELECT root_member_id,'member',true FROM installation_identities i
        WHERE NOT EXISTS (SELECT FROM members WHERE id=i.root_member_id AND organization_id=system_organization_id());

-- A source with a missing application reservation cannot prove ownership.
DO $$
BEGIN
    IF EXISTS (SELECT FROM resource_ids r WHERE kind IN ('oidcApplication','samlServiceProvider')
               AND NOT EXISTS (SELECT FROM application_ids a WHERE a.id=r.id)) THEN
        RAISE EXCEPTION 'Missing application ID reservation' USING ERRCODE='23514';
    END IF;
END;
$$;

-- The shared application reference must still reject non-application UUIDs.
ALTER TABLE application_withdrawals ADD COLUMN resource_kind text;
UPDATE application_withdrawals w SET resource_kind=r.kind FROM resource_ids r WHERE r.id=w.application_id;
ALTER TABLE application_withdrawals
    ALTER COLUMN resource_kind SET NOT NULL,
    ADD CHECK (resource_kind IN ('oidcApplication','samlServiceProvider','reservedApplication')),
    ADD FOREIGN KEY (application_id,resource_kind) REFERENCES resource_ids(id,kind),
    DROP CONSTRAINT application_withdrawals_application_id_fkey;
DROP TRIGGER oidc_reserve_application_id ON oidc_clients;
DROP TRIGGER saml_reserve_application_id ON saml_service_providers;
DROP FUNCTION reserve_application_id();
DROP TABLE application_ids;

-- Both versions of the read-only inventory use this projection. No second
-- allocation table, including for OIDC and SAML, survives the upgrade.
CREATE VIEW application_ids AS
    SELECT id FROM resource_ids WHERE kind IN ('oidcApplication','samlServiceProvider','reservedApplication');

CREATE FUNCTION protect_resource_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME='resource_ids' AND TG_OP='UPDATE' THEN
        IF OLD.id=NEW.id AND OLD.kind=NEW.kind AND NOT OLD.retired AND NEW.retired THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'Permanent resource ID reservation' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER protect_resource_id BEFORE DELETE OR UPDATE ON resource_ids
    FOR EACH ROW EXECUTE FUNCTION protect_resource_id();

-- A verifier slot survives rotation and revocation. Only the ID of each
-- credential generation is reserved, never its secret or access policy.
ALTER TABLE oauth_api_verifiers ADD FOREIGN KEY (verifier_id,verifier_kind)
    REFERENCES resource_ids(id,kind) DEFERRABLE INITIALLY DEFERRED;

CREATE FUNCTION register_verifier_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' AND OLD.verifier_id IS NOT DISTINCT FROM NEW.verifier_id THEN
        IF NEW.verifier_id IS NOT NULL AND
           (OLD.resource_id,OLD.organization_id,OLD.secret_sha256) IS DISTINCT FROM
           (NEW.resource_id,NEW.organization_id,NEW.secret_sha256) THEN
            RAISE EXCEPTION 'Verifier rotation requires a fresh ID' USING ERRCODE='23514';
        END IF;
        RETURN NULL;
    END IF;
    IF TG_OP<>'INSERT' AND OLD.verifier_id IS NOT NULL THEN
        UPDATE resource_ids SET retired=true WHERE id=OLD.verifier_id AND NOT retired;
    END IF;
    IF TG_OP<>'DELETE' AND NEW.verifier_id IS NOT NULL THEN
        INSERT INTO resource_ids(id,kind) VALUES(NEW.verifier_id,NEW.verifier_kind);
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER register_verifier_id AFTER INSERT OR UPDATE OR DELETE ON oauth_api_verifiers
    FOR EACH ROW EXECUTE FUNCTION register_verifier_id();

-- AFTER INSERT sees only successful inserts. Upserts and DO NOTHING must not
-- reserve the discarded candidate. Retirement never frees a key for reuse.
CREATE FUNCTION register_resource_id() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    resource_id uuid;
    terminal boolean := false;
BEGIN
    IF TG_OP='DELETE' THEN
        IF TG_TABLE_NAME='oidc_clients' THEN resource_id := OLD.client_id;
        ELSE resource_id := OLD.id;
        END IF;
        UPDATE resource_ids SET retired=true WHERE id=resource_id AND NOT retired;
        RETURN NULL;
    END IF;
    IF TG_TABLE_NAME='oidc_clients' THEN resource_id := NEW.client_id;
    ELSE resource_id := NEW.id;
    END IF;
    CASE TG_TABLE_NAME
        WHEN 'saml_service_providers' THEN terminal := NEW.retired_at IS NOT NULL;
        WHEN 'authentication_providers' THEN terminal := NEW.deleted_at IS NOT NULL;
        WHEN 'member_auth_factor_bindings' THEN terminal := NEW.status='revoked';
        WHEN 'oauth_api_delegations' THEN terminal := NEW.withdrawn;
        ELSE NULL;
    END CASE;
    IF TG_OP='INSERT' THEN
        INSERT INTO resource_ids(id,kind,retired) VALUES(resource_id,NEW.resource_kind,terminal);
    ELSIF terminal THEN
        UPDATE resource_ids SET retired=true WHERE id=resource_id AND NOT retired;
    ELSIF EXISTS (SELECT FROM resource_ids WHERE id=resource_id AND retired) THEN
        RAISE EXCEPTION 'Retired resource cannot be reactivated' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END;
$$;

-- A constant discriminator gives each owning table a kind-checked foreign
-- key. Defer the check until the AFTER INSERT trigger has registered the row.
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('organizations','id','organization',NULL),
        ('members','id','member',NULL),
        ('authentication_factors','id','authenticationFactor',NULL),
        ('management_application_identities','id','applicationIdentity',NULL),
        ('oidc_clients','client_id','oidcApplication',NULL),
        ('saml_service_providers','id','samlServiceProvider','retired_at'),
        ('oauth_api_resources','id','apiResource',NULL),
        ('authentication_providers','id','provider','deleted_at'),
        ('member_auth_factor_bindings','id','binding','status'),
        ('oauth_api_delegations','id','apiDelegation','withdrawn')
    ) AS resources(owner_table,key_column,kind,terminal_column)
    LOOP
        EXECUTE format('ALTER TABLE %I
            ADD COLUMN resource_kind text NOT NULL DEFAULT %L CHECK (resource_kind=%L),
            ADD FOREIGN KEY (%I,resource_kind) REFERENCES resource_ids(id,kind) DEFERRABLE INITIALLY DEFERRED',
            r.owner_table,r.kind,r.kind,r.key_column);
        EXECUTE format('CREATE TRIGGER keep_resource_id BEFORE UPDATE OF %1$I ON %2$I
            FOR EACH ROW WHEN (OLD.%1$I IS DISTINCT FROM NEW.%1$I) EXECUTE FUNCTION protect_resource_id()',
            r.key_column,r.owner_table);
        EXECUTE format('CREATE TRIGGER register_resource_id AFTER INSERT OR DELETE%s ON %I
            FOR EACH ROW EXECUTE FUNCTION register_resource_id()',
            CASE WHEN r.terminal_column IS NULL THEN '' ELSE format(' OR UPDATE OF %I',r.terminal_column) END,
            r.owner_table);
    END LOOP;
END;
$$;

ALTER TABLE installation_identities
    ADD COLUMN root_kind text NOT NULL DEFAULT 'member' CHECK (root_kind='member'),
    ADD FOREIGN KEY (root_member_id,root_kind) REFERENCES resource_ids(id,kind) DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 53;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 53);
