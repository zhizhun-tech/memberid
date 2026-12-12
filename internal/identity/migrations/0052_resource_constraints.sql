ALTER TABLE authentication_providers ADD FOREIGN KEY (organization_id) REFERENCES organizations(id);
ALTER TABLE system_dingtalk_admissions ADD FOREIGN KEY (provider_id) REFERENCES dingtalk_applications(provider_id) ON DELETE CASCADE;
ALTER TABLE authentication_factors
    ADD CHECK (uuid_extract_version(id) IS NOT DISTINCT FROM 7),
    ADD CHECK ((type='password')=(organization_id IS NOT NULL)),
    ADD CHECK ((type IN ('dingtalk','feishu'))=(provider_id IS NOT NULL)),
    ADD FOREIGN KEY (organization_id) REFERENCES organizations(id),
    ADD FOREIGN KEY (provider_id,type) REFERENCES authentication_providers(id,type),
    ADD UNIQUE (id,provider_id), ADD UNIQUE (id,organization_id),
    ADD UNIQUE NULLS NOT DISTINCT (type,organization_id,provider_id,subject);
ALTER TABLE member_auth_factor_bindings
    ADD COLUMN password_organization_id uuid GENERATED ALWAYS AS (CASE WHEN factor_type='password' THEN organization_id END) STORED,
    ADD CHECK ((factor_type IN ('dingtalk','feishu'))=(provider_id IS NOT NULL)),
    ADD FOREIGN KEY (authentication_factor_id,password_organization_id) REFERENCES authentication_factors(id,organization_id),
    ADD FOREIGN KEY (authentication_factor_id,provider_id) REFERENCES authentication_factors(id,provider_id),
    ADD FOREIGN KEY (provider_id,factor_type,organization_id) REFERENCES authentication_providers(id,type,organization_id);
CREATE UNIQUE INDEX member_feishu_source ON member_auth_factor_bindings (member_id,provider_id) WHERE factor_type='feishu';

ALTER TABLE dingtalk_applications
    ADD COLUMN provider_type text GENERATED ALWAYS AS ('dingtalk'::text) STORED,
    ADD FOREIGN KEY (provider_id,provider_type,organization_id) REFERENCES authentication_providers(id,type,organization_id);
ALTER TABLE feishu_applications
    ADD COLUMN provider_type text GENERATED ALWAYS AS ('feishu'::text) STORED,
    ADD FOREIGN KEY (provider_id,provider_type,organization_id) REFERENCES authentication_providers(id,type,organization_id);

CREATE FUNCTION register_authentication_provider() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        UPDATE authentication_providers SET deleted_at=now() WHERE id=OLD.provider_id;
        RETURN OLD;
    END IF;
    INSERT INTO authentication_providers(id,type,organization_id) VALUES(NEW.provider_id,TG_ARGV[0],NEW.organization_id);
    RETURN NEW;
END;
$$;
CREATE TRIGGER register_dingtalk_provider BEFORE INSERT OR DELETE ON dingtalk_applications
    FOR EACH ROW EXECUTE FUNCTION register_authentication_provider('dingtalk');
CREATE TRIGGER register_feishu_provider BEFORE INSERT OR DELETE ON feishu_applications
    FOR EACH ROW EXECUTE FUNCTION register_authentication_provider('feishu');

CREATE FUNCTION system_organization_id() RETURNS uuid LANGUAGE sql STABLE AS $$
    SELECT organization_id FROM organization_login_slugs WHERE slug='system';
$$;
CREATE OR REPLACE FUNCTION keep_root_factor() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.organization_id=system_organization_id() THEN
        RAISE EXCEPTION 'System root password identity is permanent' USING ERRCODE='23514';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER keep_root_factor BEFORE DELETE OR UPDATE OF id,type,organization_id,subject ON authentication_factors
    FOR EACH ROW WHEN (OLD.type='password' AND OLD.subject='root') EXECUTE FUNCTION keep_root_factor();

-- Bootstrap inserts the factor and binding in the same transaction.
CREATE OR REPLACE FUNCTION check_root_factor_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.organization_id=system_organization_id() AND NOT EXISTS (
        SELECT 1 FROM member_auth_factor_bindings b JOIN installation_identities i ON i.root_member_id=b.member_id
        WHERE b.organization_id=NEW.organization_id AND b.authentication_factor_id=NEW.id AND b.factor_type='password'
    ) THEN
        RAISE EXCEPTION 'System root username is reserved' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER check_root_factor_owner AFTER INSERT OR UPDATE ON authentication_factors
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.type='password' AND NEW.subject='root')
    EXECUTE FUNCTION check_root_factor_owner();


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

-- Scope source IDs to the owner or the lifetime of one enrollment.
ALTER TABLE oidc_clients ADD COLUMN authentication_policy jsonb;
ALTER TABLE oidc_application_enablements ADD COLUMN authentication_policy jsonb;
ALTER TABLE saml_service_providers ADD COLUMN authentication_policy jsonb;
ALTER TABLE saml_application_enablements ADD COLUMN authentication_policy jsonb;
