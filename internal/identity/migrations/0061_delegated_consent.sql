-- Decisions survive sign-out and grant retirement. Preserve intervals of
-- coverage so a later approval cannot revive an earlier credential.
CREATE TABLE oauth_personal_consents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    member_id uuid NOT NULL,
    client_id uuid NOT NULL REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    recipient text COLLATE "C" NOT NULL,
    permission text COLLATE "C" NOT NULL,
    offline boolean NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    approved_order bigint NOT NULL,
    withdrawn_order bigint CHECK (withdrawn_order > approved_order),
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id)
);
CREATE UNIQUE INDEX oauth_personal_consent_active ON oauth_personal_consents
    (member_id,client_id,permission,recipient) WHERE withdrawn_order IS NULL;
CREATE INDEX oauth_personal_consent_history ON oauth_personal_consents(member_id,client_id);

-- Only an explicit consumer approval participates. Keep organization and
-- personal writes in different database roles.
ALTER TABLE oauth_api_decisions ADD COLUMN offline_consent boolean NOT NULL DEFAULT false;
CREATE TABLE oauth_organization_consents (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    client_id uuid NOT NULL REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    recipient text COLLATE "C" NOT NULL,
    permission text COLLATE "C" NOT NULL,
    offline boolean NOT NULL,
    approved_order bigint NOT NULL,
    withdrawn_order bigint CHECK (withdrawn_order > approved_order),
    PRIMARY KEY (organization_id,client_id,resource_id,permission,approved_order)
);

-- Existing online waivers confer no offline rights.
INSERT INTO oauth_organization_consents
SELECT d.organization_id,d.client_id,d.resource_id,r.resource_uri,d.resource_id::text||'/'||s,false,0,NULL
FROM oauth_api_decisions d JOIN oauth_api_resources r ON r.id=d.resource_id
CROSS JOIN LATERAL unnest(d.scopes) s WHERE d.authority='consumer' AND d.preauthorized;

CREATE FUNCTION track_organization_consent() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE boundary bigint := nextval('authentication_order');
BEGIN
    UPDATE oauth_organization_consents SET withdrawn_order=boundary
    WHERE organization_id=NEW.organization_id AND client_id=NEW.client_id AND resource_id=NEW.resource_id
      AND withdrawn_order IS NULL AND (NOT NEW.preauthorized OR offline<>NEW.offline_consent
          OR split_part(permission,'/',2)<>ALL(NEW.scopes));
    IF NEW.preauthorized THEN
        INSERT INTO oauth_organization_consents
        SELECT NEW.organization_id,NEW.client_id,NEW.resource_id,r.resource_uri,
               NEW.resource_id::text||'/'||s,NEW.offline_consent,boundary,NULL
        FROM oauth_api_resources r CROSS JOIN LATERAL unnest(NEW.scopes) s
        WHERE r.id=NEW.resource_id AND NOT EXISTS (
            SELECT FROM oauth_organization_consents c WHERE c.organization_id=NEW.organization_id
            AND c.client_id=NEW.client_id AND c.resource_id=NEW.resource_id
            AND c.permission=NEW.resource_id::text||'/'||s AND c.withdrawn_order IS NULL);
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER record_organization_consent AFTER INSERT OR UPDATE OF preauthorized,offline_consent,scopes
    ON oauth_api_decisions FOR EACH ROW WHEN (NEW.authority='consumer') EXECUTE FUNCTION track_organization_consent();

-- Classify under the old terms before stripping registration fields. Even a
-- narrowed credential came from an approval which ended at SSO logout.
UPDATE oidc_grants g SET revoked_at=statement_timestamp()
WHERE g.revoked_at IS NULL AND (g.data @> '{"sessionRefresh":true}'
    OR g.data->'scopes' ? 'offline_access'
    OR EXISTS (SELECT FROM oidc_refresh_tokens t WHERE t.grant_id=g.id)
    OR EXISTS (SELECT FROM oidc_clients c WHERE c.client_id=g.client_id AND
        (coalesce((c.registration->>'grantIdleMinutes')::int,0)<>0 OR
         coalesce((c.registration->>'grantMaxAgeMinutes')::int,0)<>0)));

-- Restart only affected interactions. Keep consumed codes as replay evidence.
UPDATE authentication_requests r SET expires_at=statement_timestamp()
WHERE r.protocol='oidc' AND r.consumed_at IS NULL AND r.expires_at>statement_timestamp()
    AND (r.data @> '{"sessionRefresh":true}' OR r.data->'scopes' ? 'offline_access'
         OR EXISTS (SELECT FROM oidc_clients c WHERE c.client_id=r.client_id AND
            (c.registration @> '{"sessionRefresh":true}' OR
             coalesce((c.registration->>'grantIdleMinutes')::int,0)<>0 OR
             coalesce((c.registration->>'grantMaxAgeMinutes')::int,0)<>0)));

UPDATE oidc_clients SET registration=registration-'grantIdleMinutes'-'grantMaxAgeMinutes'-'sessionRefresh',
    revision=revision+1,login_revision=revision+1
WHERE registration ?| ARRAY['grantIdleMinutes','grantMaxAgeMinutes','sessionRefresh'];

-- Remove spent verifiers only after classifying their grants. Authorization
-- code consumption and historical audit evidence remain independent.
DELETE FROM oidc_refresh_tokens WHERE consumed_at IS NOT NULL;
ALTER TABLE oidc_refresh_tokens DROP COLUMN consumed_at;
ALTER TABLE oidc_refresh_tokens ADD COLUMN expires_at timestamptz;
UPDATE oidc_refresh_tokens t SET expires_at=least(g.expires_at,g.absolute_expires_at,g.revoked_at)
    FROM oidc_grants g WHERE t.grant_id=g.id;
ALTER TABLE oidc_refresh_tokens ALTER COLUMN expires_at SET NOT NULL;
CREATE INDEX oidc_refresh_expiry ON oidc_refresh_tokens(expires_at);

ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check;
UPDATE memberid_schema SET version = 61;
ALTER TABLE memberid_schema ADD CONSTRAINT memberid_schema_version_check CHECK (version = 61);
