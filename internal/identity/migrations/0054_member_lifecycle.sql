ALTER TABLE dingtalk_applications ADD COLUMN auto_reactivate_members boolean NOT NULL DEFAULT false;
ALTER TABLE feishu_applications ADD COLUMN auto_reactivate_members boolean NOT NULL DEFAULT false;

-- Employment evidence belongs to one binding, even when another method is in use.
ALTER TABLE member_auth_factor_bindings
    ADD COLUMN employment_revision bigint NOT NULL DEFAULT 0,
    ADD COLUMN employment_confirmed_at timestamptz,
    ADD COLUMN employment_departed boolean NOT NULL DEFAULT false,
    ADD UNIQUE (member_id,id);
ALTER TABLE members
    ADD COLUMN creation_source text NOT NULL DEFAULT 'unknown' CHECK (creation_source IN ('unknown','local','external')),
    ADD COLUMN creation_provider_id uuid REFERENCES authentication_providers(id),
    ADD COLUMN authority_kind text NOT NULL DEFAULT 'local' CHECK (authority_kind IN ('local','external')),
    ADD COLUMN authority_binding_id uuid,
    ADD CONSTRAINT member_authority_check CHECK ((authority_kind='external')=(authority_binding_id IS NOT NULL)),
    ADD FOREIGN KEY (id,authority_binding_id) REFERENCES member_auth_factor_bindings(member_id,id);
ALTER TABLE members ALTER COLUMN creation_source SET DEFAULT 'local';
CREATE INDEX members_authority ON members(authority_binding_id) WHERE authority_binding_id IS NOT NULL;

UPDATE member_auth_factor_bindings b SET employment_confirmed_at=i.verified_at,employment_departed=m.external_departure
FROM dingtalk_identities i JOIN members m ON m.id=i.member_id,authentication_factors f
WHERE b.member_id=i.member_id AND b.provider_id=i.provider_id AND b.factor_type='dingtalk'
 AND f.id=b.authentication_factor_id AND f.subject=i.union_id;
UPDATE member_auth_factor_bindings b SET employment_departed=fm.departed,
 employment_confirmed_at=CASE WHEN NOT fm.departed THEN fm.checked_at END
FROM feishu_memberships fm WHERE fm.binding_id=b.id;
-- Preserve even a historical restriction on a revoked or ambiguous binding.
UPDATE members m SET external_departure=true WHERE EXISTS (
 SELECT FROM member_auth_factor_bindings b WHERE b.member_id=m.id AND b.employment_departed);

CREATE VIEW lifecycle_connections AS
 SELECT organization_id,provider_id,display_name,enabled,authorization_status,auto_reactivate_members FROM dingtalk_applications
 UNION ALL
 SELECT organization_id,provider_id,display_name,enabled,authorization_status,auto_reactivate_members FROM feishu_applications;

CREATE FUNCTION employment_current(confirmed_at timestamptz, checked_at timestamptz)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT confirmed_at IS NOT NULL AND confirmed_at > checked_at - interval '72 hours'
$$;

CREATE VIEW member_employment AS
 SELECT b.member_id,b.id AS binding_id,b.organization_id,b.provider_id,b.factor_type,c.display_name,c.auto_reactivate_members,
 b.employment_departed,b.employment_confirmed_at,c.enabled,c.authorization_status,
 (b.status='active' AND f.status='active' AND c.enabled AND NOT b.employment_departed
  AND employment_current(b.employment_confirmed_at,clock_timestamp())) AS current_employment
 FROM member_auth_factor_bindings b JOIN authentication_factors f ON f.id=b.authentication_factor_id
 JOIN lifecycle_connections c ON c.organization_id=b.organization_id AND c.provider_id=b.provider_id
 WHERE b.factor_type IN ('feishu','dingtalk') AND f.provider_id=b.provider_id;

-- Only explicit creation records establish provenance. Never guess which of
-- several providers created a Member from binding order or timestamps.
UPDATE members m SET creation_source='local'
WHERE EXISTS (SELECT FROM management_events e WHERE e.member_uuid=m.id AND e.organization_uuid=m.organization_id AND e.action='member.create')
 OR EXISTS (SELECT FROM installation_identities i WHERE i.root_member_id=m.id)
 OR EXISTS (SELECT FROM organization_enrollments e WHERE e.member_id=m.id);
WITH recorded AS (
 SELECT e.member_uuid, e.organization_uuid, array_agg(DISTINCT e.changes->>'providerId') AS providers
 FROM management_events e WHERE e.action='member.directoryProvision' GROUP BY 1,2
)
UPDATE members m SET creation_source='external',creation_provider_id=p.id
FROM recorded r JOIN authentication_providers p ON p.organization_id=r.organization_uuid AND p.id::text=r.providers[1]
WHERE m.id=r.member_uuid AND m.organization_id=r.organization_uuid AND m.creation_source='unknown'
 AND cardinality(r.providers)=1;
WITH candidates AS (
 SELECT b.member_id,array_agg(b.id) AS ids
 FROM member_auth_factor_bindings b JOIN members m ON m.id=b.member_id
 JOIN authentication_factors f ON f.id=b.authentication_factor_id
 JOIN lifecycle_connections c ON c.provider_id=b.provider_id AND c.organization_id=b.organization_id
 WHERE b.status='active' AND f.status='active' AND f.provider_id=b.provider_id
 AND (b.employment_confirmed_at IS NOT NULL OR b.employment_departed)
 AND (m.creation_source='external' AND m.creation_provider_id=b.provider_id OR
      m.creation_source='unknown' AND NOT EXISTS (SELECT FROM management_events e
       WHERE e.member_uuid=m.id AND e.action='member.directoryProvision'))
 GROUP BY b.member_id HAVING count(*)=1
)
UPDATE members m SET authority_kind='external',authority_binding_id=c.ids[1]
FROM candidates c WHERE m.id=c.member_id;

-- A pause that began before upgrade also needs verification on resumption.
UPDATE member_auth_factor_bindings b SET employment_confirmed_at=NULL
FROM lifecycle_connections c WHERE c.provider_id=b.provider_id AND NOT c.enabled;

-- One outstanding correction per Member. Retain counts after a resource
-- disappears, but never retain a right to a new resource or enrollment.
CREATE TABLE member_departures (
    member_id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    binding_id uuid NOT NULL,
    departure_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    departed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    administrator boolean NOT NULL,
    group_count integer NOT NULL,
    application_count integer NOT NULL,
    UNIQUE (member_id,organization_id),
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id) ON DELETE CASCADE,
    FOREIGN KEY (member_id,binding_id) REFERENCES member_auth_factor_bindings(member_id,id) ON DELETE CASCADE
);
CREATE TABLE departed_group_memberships (
    member_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (member_id,group_id),
    FOREIGN KEY (member_id,organization_id) REFERENCES member_departures(member_id,organization_id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id,group_id) REFERENCES member_groups(organization_id,id) ON DELETE CASCADE
);
CREATE TABLE departed_application_admissions (
    member_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL,
    activation_id uuid,
    PRIMARY KEY (member_id,client_id),
    FOREIGN KEY (member_id,organization_id) REFERENCES member_departures(member_id,organization_id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id,client_id) REFERENCES oidc_member_admissions ON DELETE CASCADE
);
