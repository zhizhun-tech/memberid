-- All mappings must identify exactly one source reservation. Verifiers
-- retain their own UUID and have no entry in the distributed manifest.
DO $$
BEGIN
    IF EXISTS (SELECT FROM rekey_ids m FULL JOIN
        (SELECT * FROM resource_ids WHERE kind<>'apiVerifier') r
        ON m.source_id=r.id AND m.kind=r.kind WHERE m.source_id IS NULL OR r.id IS NULL)
    THEN RAISE EXCEPTION 'Resource reservations do not match the reviewed inventory'; END IF;
END;
$$;
INSERT INTO resource_ids(id,kind,retired)
    SELECT m.target_id,r.kind,r.retired FROM resource_ids r JOIN rekey_ids m ON r.id=m.source_id
    WHERE m.source_id<>m.target_id;
UPDATE resource_ids r SET retired=true FROM rekey_ids m
    WHERE r.id=m.source_id AND m.source_id<>m.target_id AND NOT r.retired;

CREATE FUNCTION pg_temp.destination(source uuid, expected text) RETURNS uuid
LANGUAGE plpgsql STRICT STABLE AS $$
DECLARE destination uuid;
BEGIN
    SELECT target_id INTO STRICT destination FROM pg_temp.rekey_ids WHERE source_id=source AND kind=expected;
    RETURN destination;
END;
$$;

-- A missing allow-list entry must never become an unrestricted policy.
CREATE FUNCTION pg_temp.remap_policy(policy jsonb) RETURNS jsonb
LANGUAGE plpgsql STRICT STABLE AS $$
DECLARE field text;
BEGIN
    FOREACH field IN ARRAY ARRAY['dingTalkProviderIds','feishuProviderIds'] LOOP
        IF policy ? field AND policy->field <> 'null'::jsonb THEN
            policy := jsonb_set(policy,ARRAY[field],coalesce((
                SELECT jsonb_agg(pg_temp.destination(id::uuid,'provider') ORDER BY n)
                FROM jsonb_array_elements_text(policy->field) WITH ORDINALITY AS p(id,n)
            ),'[]'::jsonb));
        END IF;
    END LOOP;
    RETURN policy;
END;
$$;

UPDATE organizations SET id=pg_temp.destination(id,'organization');
UPDATE organization_login_slugs SET organization_id=pg_temp.destination(organization_id,'organization');
UPDATE installation_identities SET root_member_id=pg_temp.destination(root_member_id,'member');
UPDATE members SET id=pg_temp.destination(id,'member'),organization_id=pg_temp.destination(organization_id,'organization');
UPDATE member_emails SET member_id=pg_temp.destination(member_id,'member'),organization_id=pg_temp.destination(organization_id,'organization');
UPDATE administrators SET member_id=pg_temp.destination(member_id,'member'),organization_id=pg_temp.destination(organization_id,'organization');
UPDATE authentication_providers SET id=pg_temp.destination(id,'provider'),organization_id=pg_temp.destination(organization_id,'organization');
UPDATE authentication_factors SET id=pg_temp.destination(id,'authenticationFactor'),
    organization_id=pg_temp.destination(organization_id,'organization'),provider_id=pg_temp.destination(provider_id,'provider');
UPDATE member_auth_factor_bindings SET id=pg_temp.destination(id,'binding'),
    member_id=pg_temp.destination(member_id,'member'),organization_id=pg_temp.destination(organization_id,'organization'),
    authentication_factor_id=pg_temp.destination(authentication_factor_id,'authenticationFactor'),provider_id=pg_temp.destination(provider_id,'provider');
UPDATE password_credentials SET authentication_factor_id=pg_temp.destination(authentication_factor_id,'authenticationFactor');
UPDATE feishu_memberships SET binding_id=pg_temp.destination(binding_id,'binding');
UPDATE feishu_applications SET provider_id=pg_temp.destination(provider_id,'provider'),organization_id=pg_temp.destination(organization_id,'organization');
UPDATE dingtalk_applications SET provider_id=pg_temp.destination(provider_id,'provider'),organization_id=pg_temp.destination(organization_id,'organization');
UPDATE dingtalk_provisioning_guards SET provider_id=pg_temp.destination(provider_id,'provider');
UPDATE dingtalk_identities SET provider_id=pg_temp.destination(provider_id,'provider'),
    member_id=pg_temp.destination(member_id,'member'),organization_id=pg_temp.destination(organization_id,'organization');
UPDATE dingtalk_events SET provider_id=pg_temp.destination(provider_id,'provider');

-- SAML replay keys, NameIDs, entity IDs and upstream participant IDs do not move.
UPDATE saml_service_providers SET id=pg_temp.destination(id,'samlServiceProvider'),
    organization_id=pg_temp.destination(organization_id,'organization'),authentication_policy=pg_temp.remap_policy(authentication_policy);
UPDATE saml_organization_approvals SET service_provider_id=pg_temp.destination(service_provider_id,'samlServiceProvider'),
    organization_id=pg_temp.destination(organization_id,'organization');
UPDATE saml_application_enablements SET service_provider_id=pg_temp.destination(service_provider_id,'samlServiceProvider'),
    organization_id=pg_temp.destination(organization_id,'organization'),authentication_policy=pg_temp.remap_policy(authentication_policy);
UPDATE saml_username_templates SET service_provider_id=pg_temp.destination(service_provider_id,'samlServiceProvider'),
    organization_id=pg_temp.destination(organization_id,'organization');
UPDATE saml_name_ids SET service_provider_id=pg_temp.destination(service_provider_id,'samlServiceProvider'),
    member_id=pg_temp.destination(member_id,'member');
UPDATE authentication_requests SET saml_service_provider_id=pg_temp.destination(saml_service_provider_id,'samlServiceProvider');

UPDATE oidc_clients SET client_id=pg_temp.destination(client_id,'oidcApplication'),
    owner_organization_id=pg_temp.destination(owner_organization_id,'organization'),
    login_organization_id=pg_temp.destination(login_organization_id,'organization'),authentication_policy=pg_temp.remap_policy(authentication_policy);
UPDATE oidc_application_enablements SET client_id=pg_temp.destination(client_id,'oidcApplication'),
    organization_id=pg_temp.destination(organization_id,'organization'),authentication_policy=pg_temp.remap_policy(authentication_policy);
UPDATE management_application_identities SET id=pg_temp.destination(id,'applicationIdentity'),
    client_id=pg_temp.destination(client_id,'oidcApplication'),organization_id=pg_temp.destination(organization_id,'organization');
UPDATE application_withdrawals SET application_id=pg_temp.destination(application_id,resource_kind),
    organization_id=pg_temp.destination(organization_id,'organization');
-- API decisions and delegations have already moved with their validated review chains.
UPDATE oauth_api_resources SET id=pg_temp.destination(id,'apiResource'),
    owner_organization_id=pg_temp.destination(owner_organization_id,'organization');
UPDATE oauth_api_verifiers SET resource_id=pg_temp.destination(resource_id,'apiResource'),
    organization_id=pg_temp.destination(organization_id,'organization');

UPDATE organization_enrollments e SET organization_id=r.organization_id,member_id=r.member_id,
    binding_id=r.binding_id,authentication_factor_id=r.authentication_factor_id,
    source_factor_id=r.source_factor_id,source_binding_id=r.source_binding_id
    FROM rekeyed_enrollments r WHERE e.organization_id=r.source_organization_id;
UPDATE member_updates u SET organization_id=r.organization_id,member_id=r.member_id,
    source_organization_id=r.source_organization_id,source_member_id=r.source_member_id
    FROM rekeyed_member_updates r WHERE u.id=r.id;

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM rekey_triggers LOOP
        EXECUTE format('ALTER TABLE %s ENABLE TRIGGER %I',r.owner,r.tgname);
    END LOOP;
    FOR r IN SELECT * FROM rekey_fks LOOP
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I %s',r.owner,r.conname,r.definition);
    END LOOP;
END;
$$;
DROP FUNCTION pg_temp.remap_policy(jsonb);
DROP FUNCTION pg_temp.destination(uuid,text);
