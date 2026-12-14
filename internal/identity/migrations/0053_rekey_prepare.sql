-- Exclusive upgrade transaction only. Preserve the exact original keys,
-- match modes, cascading actions and deferral rules. Re-adding them validates
-- every row, including composite and generated references, before commit.
CREATE TEMP TABLE rekey_relations (owner regclass PRIMARY KEY) ON COMMIT DROP;
INSERT INTO rekey_relations SELECT unnest(ARRAY[
    'organizations','organization_login_slugs','installation_identities','members','member_emails',
    'authentication_providers','authentication_factors','member_auth_factor_bindings','feishu_memberships',
    'password_credentials','saml_service_providers','saml_organization_approvals','saml_application_enablements',
    'saml_name_ids','saml_username_templates','authentication_requests','oauth_api_resources','oidc_clients',
    'oauth_api_delegations','oauth_api_verifiers','oauth_api_decisions','management_application_identities',
    'oidc_application_enablements','application_withdrawals','organization_enrollments','dingtalk_applications',
    'dingtalk_provisioning_guards','dingtalk_identities','dingtalk_events','feishu_applications',
    'member_updates','administrators'
]::regclass[]);
CREATE TEMP TABLE rekey_fks ON COMMIT DROP AS
SELECT owner,conname,pg_get_constraintdef(c.oid) AS definition
FROM rekey_relations JOIN pg_constraint c ON c.conrelid=owner AND c.contype='f';
CREATE TEMP TABLE rekey_triggers ON COMMIT DROP AS
SELECT owner,tgname FROM rekey_relations JOIN pg_trigger ON tgrelid=owner
WHERE NOT tgisinternal AND tgenabled='O' AND tgname IN (
    'keep_resource_id','register_resource_id','register_verifier_id','keep_installation_identities',
    'keep_system_login_name','keep_system_application_owner','keep_root_factor',
    'keep_root_password_binding','check_root_factor_owner'
);
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM rekey_fks LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I',r.owner,r.conname);
    END LOOP;
    FOR r IN SELECT * FROM rekey_triggers LOOP
        EXECUTE format('ALTER TABLE %s DISABLE TRIGGER %I',r.owner,r.tgname);
    END LOOP;
END;
$$;

CREATE TEMP TABLE rekey_ids (
    source_id uuid PRIMARY KEY, kind text NOT NULL, target_id uuid UNIQUE NOT NULL,
    CHECK (source_id=target_id OR uuid_extract_version(target_id) IS NOT DISTINCT FROM 4)
) ON COMMIT DROP;
