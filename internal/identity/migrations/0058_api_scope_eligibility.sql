-- Existing consumer decisions admit all otherwise eligible Members. A
-- selected policy with no remaining paths admits nobody.
CREATE TABLE oauth_api_scope_policies (
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope text NOT NULL,
    selected boolean NOT NULL,
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    authority text NOT NULL DEFAULT 'consumer' CHECK (authority='consumer'),
    PRIMARY KEY (organization_id,client_id,resource_id,scope),
    FOREIGN KEY (resource_id,client_id,organization_id,authority)
        REFERENCES oauth_api_decisions ON DELETE CASCADE
);

CREATE TABLE oauth_api_scope_members (
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope text NOT NULL,
    member_id uuid NOT NULL,
    PRIMARY KEY (organization_id,client_id,resource_id,scope,member_id),
    FOREIGN KEY (organization_id,client_id,resource_id,scope) REFERENCES oauth_api_scope_policies ON DELETE CASCADE,
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id)
);

CREATE INDEX oauth_api_scope_members_by_member ON oauth_api_scope_members(member_id);

CREATE TABLE oauth_api_scope_groups (
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope text NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (organization_id,client_id,resource_id,scope,group_id),
    FOREIGN KEY (organization_id,client_id,resource_id,scope) REFERENCES oauth_api_scope_policies ON DELETE CASCADE,
    FOREIGN KEY (organization_id,group_id) REFERENCES member_groups(organization_id,id)
);
CREATE INDEX oauth_api_scope_groups_by_group ON oauth_api_scope_groups(organization_id,group_id);

CREATE VIEW oauth_api_scope_paths AS
    SELECT organization_id,client_id,resource_id,scope,member_id,NULL::uuid AS group_id FROM oauth_api_scope_members
    UNION ALL
    SELECT a.organization_id,a.client_id,a.resource_id,a.scope,m.member_id,a.group_id FROM oauth_api_scope_groups a
    JOIN member_group_memberships m USING (organization_id,group_id);

-- Decision pruning can originate at any of the three authorities. Replacing
-- the reviewed enrollment or withdrawing a permission ends that selection.
CREATE FUNCTION prune_api_scope_policies() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM oauth_api_scope_policies WHERE organization_id=OLD.organization_id
        AND client_id=OLD.client_id AND resource_id=OLD.resource_id
        AND (NEW.reviewed<>OLD.reviewed OR scope<>ALL(NEW.scopes));
    RETURN NEW;
END $$;
CREATE TRIGGER prune_api_scope_policies AFTER UPDATE ON oauth_api_decisions
    FOR EACH ROW WHEN (OLD.authority='consumer') EXECUTE FUNCTION prune_api_scope_policies();

-- This high-water mark protects outstanding requests, including those
-- which had not selected an organization when the loss occurred.
ALTER TABLE oidc_clients ADD COLUMN scope_loss_revision bigint NOT NULL DEFAULT 0;
CREATE TABLE oauth_api_scope_losses (
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL REFERENCES oidc_clients(client_id),
    resource_id uuid NOT NULL REFERENCES oauth_api_resources(id),
    scope text NOT NULL,
    member_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision>0),
    PRIMARY KEY (organization_id,client_id,resource_id,scope,member_id),
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id)
);

-- Keep corrections tied to the original restricted policy. Replacing it
-- or withdrawing approval drops the choice, even if the scope returns.
ALTER TABLE member_departures ADD COLUMN api_scope_count integer NOT NULL DEFAULT 0;
CREATE TABLE departed_api_scope_members (
    member_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    client_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope text NOT NULL,
    PRIMARY KEY (member_id,client_id,resource_id,scope),
    FOREIGN KEY (member_id,organization_id) REFERENCES member_departures(member_id,organization_id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id,client_id,resource_id,scope) REFERENCES oauth_api_scope_policies ON DELETE CASCADE
);
CREATE INDEX departed_api_scopes_by_policy ON departed_api_scope_members(organization_id,client_id,resource_id,scope);
