CREATE TABLE memberid_schema (
    version integer PRIMARY KEY CHECK (version = 52)
);
INSERT INTO memberid_schema(version) VALUES (52);

CREATE TABLE database_upgrades (
    to_version integer PRIMARY KEY,
    from_version integer NOT NULL CHECK (from_version < to_version),
    migration_sha256 text NOT NULL CHECK (migration_sha256 ~ '^[0-9a-f]{64}$'),
    backup_id text NOT NULL,
    backup_sha256 text NOT NULL CHECK (backup_sha256 ~ '^[0-9a-f]{64}$'),
    completed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE organizations (
    allow_self_service_username boolean NOT NULL DEFAULT false,
    oidc_external_allowed boolean NOT NULL DEFAULT true,
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^org_[0-9bcdfghjkmnpqrstvwxz]{27}$'),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    status text NOT NULL DEFAULT 'enabled' CHECK (status IN ('enabled', 'disabled')),
    lifecycle_revision bigint NOT NULL DEFAULT 0 CHECK (lifecycle_revision >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE organization_login_slugs (
    slug text COLLATE "C" PRIMARY KEY CHECK (
        char_length(slug) BETWEEN 1 AND 63 AND slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
    ),
    organization_id text COLLATE "C" NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE RESTRICT
);

CREATE TABLE members (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^mbr_[0-9bcdfghjkmnpqrstvwxz]{27}$'),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    manual_block boolean NOT NULL DEFAULT false,
    external_departure boolean NOT NULL DEFAULT false,
    eligibility_revision bigint NOT NULL DEFAULT 0 CHECK (eligibility_revision >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (id, organization_id)
);
CREATE INDEX member_directory ON members (organization_id, created_at, id);

CREATE TABLE member_emails (
    member_id text COLLATE "C" PRIMARY KEY,
    organization_id text COLLATE "C" NOT NULL,
    address text COLLATE "C" NOT NULL CHECK (octet_length(address) <= 254),
    revision bigint NOT NULL CHECK (revision > 0),
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (member_id, organization_id) REFERENCES members(id, organization_id)
);
CREATE UNIQUE INDEX member_email_organization_address ON member_emails (organization_id, lower(address)) WHERE address <> '';

CREATE TABLE authentication_factors (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^af_[0-9bcdfghjkmnpqrstvwxz]{27}$'),
    type text NOT NULL CHECK (type IN ('phone', 'dingtalk', 'feishu', 'password')),
    namespace text NOT NULL CHECK (char_length(namespace) BETWEEN 1 AND 512),
    subject text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 512),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (type, namespace, subject),
    UNIQUE (id, type),
    UNIQUE (id, type, namespace)
);

CREATE TABLE member_auth_factor_bindings (
    source_deleted boolean NOT NULL DEFAULT false CONSTRAINT binding_deleted_source_check CHECK (NOT source_deleted OR (factor_type IN ('dingtalk','feishu') AND status='revoked')),
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    member_id text COLLATE "C" NOT NULL,
    organization_id text COLLATE "C" NOT NULL,
    authentication_factor_id text COLLATE "C" NOT NULL,
    factor_type text NOT NULL,
    provider_namespace text,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    FOREIGN KEY (member_id, organization_id) REFERENCES members(id, organization_id),
    FOREIGN KEY (authentication_factor_id, factor_type) REFERENCES authentication_factors(id, type),
    FOREIGN KEY (authentication_factor_id, factor_type, provider_namespace) REFERENCES authentication_factors(id, type, namespace) ON UPDATE CASCADE,
    UNIQUE (organization_id, authentication_factor_id),
    CHECK ((factor_type = 'feishu') = (provider_namespace IS NOT NULL)),
    CHECK ((status = 'active' AND revoked_at IS NULL) OR (status = 'revoked' AND revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX member_single_factor_type ON member_auth_factor_bindings (member_id, factor_type) WHERE factor_type <> 'feishu' AND NOT source_deleted;
CREATE UNIQUE INDEX member_feishu_source ON member_auth_factor_bindings (member_id, provider_namespace) WHERE factor_type = 'feishu';

CREATE TABLE feishu_memberships (
    binding_id uuid PRIMARY KEY REFERENCES member_auth_factor_bindings(id),
    departed boolean NOT NULL DEFAULT false,
    checked_at timestamptz,
    attempted_at timestamptz NOT NULL DEFAULT '-infinity',
    CHECK (NOT departed OR checked_at IS NOT NULL)
);
CREATE INDEX feishu_memberships_due ON feishu_memberships (attempted_at, binding_id);

CREATE TABLE password_credentials (
    authentication_factor_id text COLLATE "C" PRIMARY KEY REFERENCES authentication_factors(id),
    salt bytea NOT NULL CHECK (octet_length(salt) = 16),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    iterations integer NOT NULL CHECK (iterations BETWEEN 600000 AND 2000000)
);

CREATE TABLE password_attempt_windows (
    account_hash bytea PRIMARY KEY CHECK (octet_length(account_hash) = 32),
    attempts smallint NOT NULL CHECK (attempts BETWEEN 1 AND 10),
    expires_at timestamptz NOT NULL
);
CREATE INDEX password_attempt_expiry ON password_attempt_windows(expires_at);

CREATE TABLE phone_challenges (
    id text COLLATE "C" PRIMARY KEY,
    phone_number text NOT NULL,
    binding_hash bytea NOT NULL CHECK (octet_length(binding_hash) = 32),
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash) = 32),
    source_hash bytea NOT NULL CHECK (octet_length(source_hash) = 32),
    client_hash bytea NOT NULL CHECK (octet_length(client_hash) = 32),
    code_mac bytea NOT NULL CHECK (octet_length(code_mac) = 32),
    ready boolean NOT NULL DEFAULT false,
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);
CREATE INDEX phone_challenge_send_window ON phone_challenges (created_at);
CREATE INDEX phone_challenge_rate_limit ON phone_challenges (phone_number, created_at);

CREATE TABLE saml_service_providers (
    id text COLLATE "C" PRIMARY KEY,
    entity_id text COLLATE "C" NOT NULL UNIQUE,
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    revision bigint NOT NULL CHECK (revision > 0),
    data jsonb NOT NULL,
    retired_at timestamptz,
    login_revision bigint NOT NULL DEFAULT 1 CHECK (login_revision > 0),
    CONSTRAINT saml_allow_missing_username_boolean CHECK (
        NOT (data ? 'allowMissingUsername') OR jsonb_typeof(data->'allowMissingUsername') = 'boolean'
    ),
    CONSTRAINT saml_username_templates_object CHECK (
        NOT (data ? 'usernameTemplates') OR jsonb_typeof(data->'usernameTemplates') = 'object'
    )
);
CREATE TABLE saml_organization_approvals (
    service_provider_id text COLLATE "C" NOT NULL REFERENCES saml_service_providers(id),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    PRIMARY KEY (service_provider_id, organization_id)
);
CREATE TABLE saml_application_enablements (
    service_provider_id text COLLATE "C" NOT NULL REFERENCES saml_service_providers(id),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    activation_id uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (service_provider_id, organization_id)
);
CREATE TABLE saml_name_ids (
    service_provider_id text COLLATE "C" NOT NULL REFERENCES saml_service_providers(id) ON UPDATE CASCADE,
    member_id text COLLATE "C" NOT NULL REFERENCES members(id),
    value text COLLATE "C" NOT NULL CHECK (char_length(value) BETWEEN 1 AND 256),
    source text NOT NULL DEFAULT 'generated' CHECK (source IN ('generated', 'legacy')),
    created_by text NOT NULL DEFAULT 'protocol',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (service_provider_id, member_id),
    UNIQUE (service_provider_id, value)
);
CREATE TABLE authentication_sessions (
    id text COLLATE "C" PRIMARY KEY,
    secret_hash text NOT NULL UNIQUE,
    verification jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    account_member_id text COLLATE "C" REFERENCES members(id) ON DELETE SET NULL
);
CREATE TABLE authentication_requests (
    id text COLLATE "C" PRIMARY KEY,
    protocol text NOT NULL DEFAULT 'oidc' CHECK (protocol IN ('oidc','saml')),
    saml_service_provider_id text COLLATE "C" REFERENCES saml_service_providers(id) ON UPDATE CASCADE,
    saml_request_id text COLLATE "C",
    client_id text NOT NULL,
    data jsonb NOT NULL,
    code_hash text UNIQUE,
    revision bigint NOT NULL DEFAULT 1,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    UNIQUE (saml_service_provider_id, saml_request_id),
    CHECK ((protocol='saml') = (saml_service_provider_id IS NOT NULL AND saml_request_id IS NOT NULL)),
    CHECK (protocol='oidc' OR code_hash IS NULL)
);
CREATE TABLE oauth_api_resources (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^api_[0-9bcdfghjkmnpqrstvwxz]{27}$'),
    owner_organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    resource_uri text COLLATE "C" NOT NULL UNIQUE CHECK (octet_length(resource_uri) BETWEEN 1 AND 2048),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    scopes jsonb NOT NULL CHECK (jsonb_typeof(scopes) = 'array' AND jsonb_array_length(scopes) BETWEEN 1 AND 64),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0)
);
CREATE INDEX oauth_api_resources_owner ON oauth_api_resources(owner_organization_id, id);

CREATE TABLE oauth_evidence_audiences (
    uri text COLLATE "C" PRIMARY KEY
);

CREATE TABLE oidc_clients (
    owner_blocked boolean NOT NULL DEFAULT false,
    owner_activation_id uuid,
    client_id text COLLATE "C" PRIMARY KEY CHECK (client_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    enabled boolean NOT NULL,
    system boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    registration jsonb NOT NULL,
    owner_organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    published boolean NOT NULL DEFAULT false,
    CONSTRAINT oidc_clients_member_owner_check CHECK (
        system OR registration->>'subjectKind' <> 'member'
        OR (registration->>'organizationId') IS NOT DISTINCT FROM owner_organization_id
    ),
    CONSTRAINT oidc_clients_organization_scope_check CHECK (
        NOT registration ? 'allowOrganizationScope'
        OR registration @> '{"allowOrganizationScope": false}'
        OR registration @> '{"allowOrganizationScope": true, "subjectKind": "member"}'
    ),
    CHECK (NOT system OR enabled),
    CHECK ((registration->>'client_id') IS NOT DISTINCT FROM client_id)
);

CREATE TABLE oauth_api_verifiers (
    resource_id text COLLATE "C" NOT NULL REFERENCES oauth_api_resources(id),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    verifier_id text COLLATE "C" UNIQUE,
    secret_sha256 text,
    revision bigint NOT NULL CHECK (revision > 0),
    resource_revision bigint NOT NULL,
    owner_lifecycle bigint NOT NULL,
    consumer_lifecycle bigint NOT NULL,
    CHECK ((verifier_id IS NULL) = (secret_sha256 IS NULL)),
    PRIMARY KEY (resource_id, organization_id)
);

CREATE TABLE oauth_api_decisions (
    resource_id text COLLATE "C" NOT NULL REFERENCES oauth_api_resources(id),
    client_id text COLLATE "C" NOT NULL REFERENCES oidc_clients(client_id),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    authority text NOT NULL CHECK (authority IN ('resource', 'client', 'consumer')),
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    reviewed text NOT NULL,
    scopes text[] NOT NULL,
    preauthorized boolean NOT NULL CHECK (NOT preauthorized OR (authority = 'consumer' AND cardinality(scopes) > 0)),
    PRIMARY KEY (resource_id, client_id, organization_id, authority)
);

CREATE TABLE management_application_identities (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^aid_[0-9bcdfghjkmnpqrstvwxz]{27}$'),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    client_id text COLLATE "C" NOT NULL REFERENCES oidc_clients(client_id),
    assigned boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    directory_provisioning boolean NOT NULL DEFAULT false,
    UNIQUE (organization_id, client_id)
);

CREATE TABLE management_application_tokens (
    id uuid PRIMARY KEY,
    identity_id text COLLATE "C" NOT NULL REFERENCES management_application_identities(id),
    identity_revision bigint NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX management_application_tokens_expiry ON management_application_tokens(expires_at);

CREATE TABLE oidc_application_enablements (
    allow_sign_in boolean,
    client_id text COLLATE "C" NOT NULL REFERENCES oidc_clients(client_id),
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    activation_id uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (client_id, organization_id)
);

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

CREATE TABLE application_ids (
    id text COLLATE "C" PRIMARY KEY
);
CREATE FUNCTION reserve_application_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO application_ids(id) VALUES (to_jsonb(NEW)->>TG_ARGV[0]);
    RETURN NEW;
END;
$$;
CREATE TRIGGER oidc_reserve_application_id AFTER INSERT ON oidc_clients
    FOR EACH ROW EXECUTE FUNCTION reserve_application_id('client_id');
CREATE TRIGGER saml_reserve_application_id AFTER INSERT ON saml_service_providers
    FOR EACH ROW EXECUTE FUNCTION reserve_application_id('id');

CREATE TABLE oidc_logout_sessions (
    session_id text COLLATE "C" NOT NULL REFERENCES authentication_sessions(id) ON DELETE CASCADE,
    client_id text COLLATE "C" NOT NULL REFERENCES oidc_clients(client_id),
    subject text COLLATE "C" NOT NULL,
    destination_hash text NOT NULL,
    sid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    logout_id uuid NOT NULL DEFAULT gen_random_uuid(),
    logged_out_at timestamptz,
    next_attempt_at timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    PRIMARY KEY (session_id, client_id, subject, destination_hash)
);
CREATE INDEX oidc_logout_due ON oidc_logout_sessions(next_attempt_at) WHERE next_attempt_at IS NOT NULL;

CREATE TABLE oidc_grants (
    id text COLLATE "C" PRIMARY KEY,
    client_id text NOT NULL,
    session_id text COLLATE "C" NOT NULL REFERENCES authentication_sessions(id) ON DELETE CASCADE,
    data jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX oidc_grants_client_active ON oidc_grants (client_id) WHERE revoked_at IS NULL;

CREATE TABLE oidc_access_tokens (
    id text COLLATE "C" PRIMARY KEY,
    grant_id text COLLATE "C" NOT NULL REFERENCES oidc_grants(id) ON DELETE CASCADE,
    data jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX oidc_requests_expiry ON authentication_requests(expires_at);
CREATE INDEX authentication_sessions_expiry ON authentication_sessions(expires_at);
CREATE INDEX authentication_sessions_member ON authentication_sessions(account_member_id) WHERE account_member_id IS NOT NULL;
CREATE INDEX oidc_grants_member_sessions ON oidc_grants((data->>'memberId'), session_id);
CREATE INDEX oidc_grants_session ON oidc_grants(session_id);
CREATE INDEX oidc_grants_expiry ON oidc_grants(expires_at);
CREATE INDEX oidc_access_expiry ON oidc_access_tokens(expires_at);

CREATE TABLE oidc_refresh_tokens (
    id text COLLATE "C" PRIMARY KEY,
    secret_hash text NOT NULL UNIQUE,
    grant_id text COLLATE "C" NOT NULL REFERENCES oidc_grants(id) ON DELETE CASCADE,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    consumed_at timestamptz
);
CREATE INDEX oidc_refresh_family ON oidc_refresh_tokens(grant_id);

CREATE TABLE organization_enrollments (
    organization_id text COLLATE "C" PRIMARY KEY REFERENCES organizations(id),
    member_id text COLLATE "C" NOT NULL,
    binding_id uuid NOT NULL UNIQUE REFERENCES member_auth_factor_bindings(id),
    authentication_factor_id text COLLATE "C" NOT NULL REFERENCES authentication_factors(id),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    created_at timestamptz NOT NULL,
    idempotency_key uuid UNIQUE,
    FOREIGN KEY (member_id, organization_id) REFERENCES members(id, organization_id)
);

CREATE TABLE dingtalk_applications (
    auto_create_members boolean NOT NULL DEFAULT false,
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    namespace text COLLATE "C" PRIMARY KEY,
    display_name text NOT NULL DEFAULT 'DingTalk' CHECK (char_length(display_name) BETWEEN 1 AND 128),
    enabled boolean NOT NULL DEFAULT true,
    corp_id text NOT NULL,
    client_id text NOT NULL UNIQUE,
    revision bigint NOT NULL CHECK (revision > 0),
    secret_ciphertext bytea NOT NULL,
    authorization_status text NOT NULL DEFAULT 'active' CHECK (authorization_status IN ('active', 'revoked')),
    authorization_revision bigint NOT NULL DEFAULT 1 CHECK (authorization_revision > 0),
    directory_revision bigint NOT NULL DEFAULT 0 CHECK (directory_revision >= 0),
    authorization_verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_revocation_revision bigint NOT NULL DEFAULT 0 CHECK (last_revocation_revision >= 0),
    UNIQUE (organization_id,namespace)
);
CREATE INDEX dingtalk_applications_organization ON dingtalk_applications (organization_id, namespace);

CREATE TABLE dingtalk_provisioning_guards (
    namespace text COLLATE "C" NOT NULL REFERENCES dingtalk_applications(namespace) ON DELETE CASCADE,
    external_member_id text COLLATE "C" NOT NULL,
    departure_revision bigint NOT NULL DEFAULT 0 CHECK (departure_revision >= 0),
    verification_id uuid NOT NULL DEFAULT gen_random_uuid(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (namespace,external_member_id)
);
CREATE INDEX dingtalk_provisioning_expiry ON dingtalk_provisioning_guards (expires_at);

CREATE TABLE dingtalk_identities (
    member_id text COLLATE "C" PRIMARY KEY,
    organization_id text COLLATE "C" NOT NULL,
    namespace text COLLATE "C" NOT NULL,
    union_id text COLLATE "C" NOT NULL,
    external_member_id text COLLATE "C" NOT NULL,
    department_ids jsonb CHECK (department_ids IS NULL OR jsonb_typeof(department_ids)='array'),
    verified_at timestamptz NOT NULL,
    last_event_time bigint NOT NULL DEFAULT 0 CHECK (last_event_time >= 0),
    last_event_departure boolean NOT NULL DEFAULT false,
    FOREIGN KEY (member_id,organization_id) REFERENCES members(id,organization_id),
    FOREIGN KEY (organization_id,namespace) REFERENCES dingtalk_applications(organization_id,namespace),
    UNIQUE (namespace,union_id),
    UNIQUE (namespace,external_member_id)
);
CREATE UNIQUE INDEX oidc_dingtalk_state ON authentication_requests ((data->'dingtalk'->>'stateHash')) WHERE data->'dingtalk' IS NOT NULL;

CREATE TABLE dingtalk_events (
    namespace text COLLATE "C" NOT NULL REFERENCES dingtalk_applications(namespace),
    event_id text COLLATE "C" NOT NULL,
    event_hash bytea NOT NULL CHECK (octet_length(event_hash) = 32),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (namespace,event_id)
);

CREATE TABLE feishu_applications (
    auto_create_members boolean NOT NULL DEFAULT false,
    organization_id text COLLATE "C" NOT NULL REFERENCES organizations(id),
    namespace text COLLATE "C" PRIMARY KEY,
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    enabled boolean NOT NULL,
    tenant_key text NOT NULL,
    client_id text NOT NULL UNIQUE,
    revision bigint NOT NULL CHECK (revision > 0),
    secret_ciphertext bytea NOT NULL,
    authorization_status text NOT NULL DEFAULT 'active' CHECK (authorization_status IN ('active', 'revoked')),
    authorization_revision bigint NOT NULL DEFAULT 1 CHECK (authorization_revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX feishu_applications_organization ON feishu_applications (organization_id, namespace);
CREATE UNIQUE INDEX oidc_feishu_state ON authentication_requests ((data->'feishu'->>'stateHash')) WHERE data->'feishu' IS NOT NULL;

CREATE TABLE account_link_requests (
    id text COLLATE "C" PRIMARY KEY,
    session_id text COLLATE "C" NOT NULL REFERENCES authentication_sessions(id) ON DELETE CASCADE,
    data jsonb NOT NULL,
    state text NOT NULL CHECK (state IN ('ready','pending','consumed','completed','canceled')),
    state_hash text UNIQUE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX account_link_session ON account_link_requests(session_id,expires_at);
CREATE INDEX account_link_expiry ON account_link_requests(expires_at);

CREATE TABLE member_updates (
    original_organization_id text,
    original_member_id text,
    id uuid PRIMARY KEY,
    organization_id text COLLATE "C" NOT NULL,
    member_id text COLLATE "C" NOT NULL,
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    response jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    FOREIGN KEY (member_id, organization_id) REFERENCES members(id, organization_id)
);

CREATE TABLE administrators (
    organization_id text COLLATE "C" NOT NULL,
    member_id text COLLATE "C" PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (member_id, organization_id) REFERENCES members(id, organization_id)
);

-- Operator-approved targets, not authentication evidence or administrator grants.
CREATE TABLE system_dingtalk_admissions (
    member_id text COLLATE "C" PRIMARY KEY REFERENCES members(id),
    namespace text COLLATE "C" NOT NULL,
    union_id text NOT NULL,
    expires_at timestamptz NOT NULL,
    UNIQUE(namespace, union_id)
);

CREATE TABLE management_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor text NOT NULL,
    -- Auditing must not acquire organization locks after a Member mutation.
    organization_id text COLLATE "C" NOT NULL,
    member_id text COLLATE "C",
    action text NOT NULL,
    changes jsonb NOT NULL,
    snapshot jsonb NOT NULL DEFAULT '{}',
    previous jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX management_event_directory ON management_events(organization_id,id);

CREATE TABLE console_logins (
    state_hash text PRIMARY KEY,
    browser_hash text NOT NULL,
    verifier text NOT NULL,
    nonce text NOT NULL,
    return_to text NOT NULL,
    switch_member_id text NOT NULL DEFAULT '',
    source_session_hash text NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL
);
CREATE TABLE console_sessions (
    secret_hash text PRIMARY KEY,
    grant_id text COLLATE "C" NOT NULL REFERENCES oidc_grants(id) ON DELETE CASCADE,
    member_id text COLLATE "C" NOT NULL REFERENCES members(id),
    csrf text NOT NULL,
    expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL
);

-- Immutable evidence survives deletion of business records. References deliberately
-- have no foreign keys: delivery can be delayed, reordered, or partially lost.
CREATE TABLE authentication_events (
    event_id text COLLATE "C" PRIMARY KEY,
    event_type text NOT NULL,
    outcome text NOT NULL,
    occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    organization_id text COLLATE "C" NOT NULL DEFAULT '',
    member_id text COLLATE "C" NOT NULL DEFAULT '',
    client_id text COLLATE "C" NOT NULL DEFAULT '',
    interaction_id text COLLATE "C" NOT NULL DEFAULT '',
    request_id text COLLATE "C" NOT NULL DEFAULT '',
    data jsonb NOT NULL CHECK (octet_length(data::text)<=8192)
);
CREATE INDEX authentication_event_time ON authentication_events(occurred_at,event_id);
CREATE INDEX authentication_event_organization ON authentication_events(organization_id,occurred_at,event_id);
CREATE INDEX authentication_event_interaction ON authentication_events(interaction_id,occurred_at,event_id);
