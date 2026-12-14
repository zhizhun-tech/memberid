-- Preserve the original text, JSON and existing indexes. Only the lookup keys
-- can move in a coordinated reassignment. Never re-interpret opaque historical
-- organization strings as newly issued UUIDs during an upgrade or restore.
ALTER TABLE authentication_events
    ALTER COLUMN organization_uuid DROP EXPRESSION,
    ALTER COLUMN member_uuid DROP EXPRESSION,
    ALTER COLUMN client_uuid DROP EXPRESSION;
ALTER TABLE management_events
    ALTER COLUMN organization_uuid DROP EXPRESSION,
    ALTER COLUMN member_uuid DROP EXPRESSION,
    ADD COLUMN target_uuid uuid;

ALTER FUNCTION resource_uuid(text,text) RENAME TO historical_resource_uuid;

-- Evidence has its own decoder. Never use this for live request parameters.
CREATE FUNCTION event_reference_uuid(value text, prefix text) RETURNS uuid
LANGUAGE plpgsql IMMUTABLE STRICT AS $$
BEGIN
    IF value ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        RETURN value::uuid;
    END IF;
    IF prefix<>'' THEN RETURN historical_resource_uuid(value,prefix); END IF;
    RETURN NULL;
END;
$$;

-- Older application strings can be opaque. Only the schema 52 application
-- codec can establish a reference when backfilling management history.
CREATE FUNCTION management_event_target(action text, changes jsonb, historical boolean) RETURNS uuid
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE app text;
BEGIN
    IF action IN ('provider.configure','provider.delete') THEN
        RETURN event_reference_uuid(changes->>'providerId','');
    ELSIF action LIKE 'saml.serviceProvider.%' THEN
        app := changes->>'id';
    ELSIF action LIKE 'oidc.application.%' THEN
        IF changes->>'clientId'<>changes->>'id' THEN RETURN NULL; END IF;
        app := coalesce(changes->>'clientId',changes->>'id');
    END IF;
    IF historical THEN RETURN historical_resource_uuid(app,'app'); END IF;
    RETURN event_reference_uuid(app,'app');
END;
$$;

-- Missing Members can still have history. Neither a conflicting kind nor a
-- Member from another organization can establish an organizational view.
CREATE FUNCTION event_owner(org uuid, member uuid) RETURNS uuid
LANGUAGE sql STABLE AS $$
    SELECT o.id FROM organizations o WHERE o.id=org
        AND NOT EXISTS (SELECT FROM resource_ids WHERE id=member AND kind<>'member')
        AND NOT EXISTS (SELECT FROM members m WHERE m.id=member AND m.organization_id<>o.id)
$$;

-- Preserve opaque former clients for exact searches. Never resolve a known
-- registration under a different protocol, including for display metadata.
CREATE FUNCTION event_client(client uuid, event_type text, purpose text) RETURNS uuid
LANGUAGE sql STABLE AS $$
    SELECT client WHERE NOT EXISTS (SELECT FROM resource_ids r WHERE r.id=client AND (
        r.retired OR r.kind NOT IN ('oidcApplication','samlServiceProvider')
        OR (event_type LIKE 'saml.%' AND r.kind<>'samlServiceProvider')
        OR ((event_type LIKE 'oidc.%' OR event_type='grant.revoke' OR purpose='accountLinking') AND r.kind<>'oidcApplication')))
$$;

UPDATE authentication_events SET organization_uuid=NULL
    WHERE organization_uuid IS NOT NULL AND (
        event_owner(organization_uuid,member_uuid) IS NULL
        OR data->>'organizationId'<>organization_id OR data->>'memberId'<>member_id);
UPDATE authentication_events SET client_uuid=NULL
    WHERE client_uuid IS NOT NULL AND (
        event_client(client_uuid,event_type,data->>'purpose') IS NULL OR data->>'clientId'<>client_id);
UPDATE management_events SET organization_uuid=event_owner(organization_uuid,member_uuid),
    target_uuid=management_event_target(action,changes,true)
    WHERE action LIKE 'saml.serviceProvider.%' OR action LIKE 'oidc.application.%'
       OR action IN ('provider.configure','provider.delete')
       OR (organization_uuid IS NOT NULL AND event_owner(organization_uuid,member_uuid) IS NULL);

CREATE FUNCTION project_event_references() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.member_uuid := event_reference_uuid(NEW.member_id,'mbr');
    NEW.organization_uuid := event_owner(event_reference_uuid(NEW.organization_id,'org'),NEW.member_uuid);
    IF TG_TABLE_NAME='authentication_events' THEN
        NEW.client_uuid := event_client(event_reference_uuid(NEW.client_id,'app'),NEW.event_type,NEW.data->>'purpose');
        IF NEW.data->>'clientId'<>NEW.client_id THEN NEW.client_uuid := NULL; END IF;
        IF NEW.data->>'organizationId'<>NEW.organization_id OR NEW.data->>'memberId'<>NEW.member_id THEN
            NEW.organization_uuid := NULL;
        END IF;
    ELSE
        NEW.target_uuid := management_event_target(NEW.action,NEW.changes,false);
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER project_event_references BEFORE INSERT ON authentication_events
    FOR EACH ROW EXECUTE FUNCTION project_event_references();
CREATE TRIGGER project_event_references BEFORE INSERT ON management_events
    FOR EACH ROW EXECUTE FUNCTION project_event_references();
