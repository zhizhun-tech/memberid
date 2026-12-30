-- Apply to a dedicated, initialized core database as its owner with psql.
-- Supply two fresh LOGIN roles without memberships. See docs/service-boundaries.md.
BEGIN;
SET LOCAL search_path = public;
GRANT USAGE ON SCHEMA public TO :"identity_role", :"management_role";
GRANT USAGE ON SEQUENCE authentication_order TO :"identity_role", :"management_role";

-- Shared live policy, resource reservations and audit attribution.
GRANT SELECT ON memberid_schema, installation_identities, organization_login_slugs,
    organizations, administrators, member_emails, authentication_providers,
    lifecycle_connections, member_employment, member_groups, member_group_memberships,
    member_admissions, admission_members, admission_groups, admission_uses, admission_paths,
    admission_losses, oidc_clients, oidc_organization_application_policies,
    oidc_application_enablements, oidc_group_visibility, oidc_visible_groups,
    oidc_private_logout_destinations, application_withdrawals, management_application_identities,
    application_directory_grants, saml_service_providers, saml_application_enablements,
    saml_organization_approvals, saml_username_templates, oauth_api_resources,
    oauth_api_delegations, oauth_api_decisions, oauth_api_verifiers, oauth_api_verifier_policies,
    oauth_api_verifier_organizations, oauth_api_scope_groups, oauth_api_scope_members,
    oauth_api_scope_paths, oauth_api_scope_losses, oauth_api_scope_policies,
    dingtalk_applications, feishu_applications
    TO :"identity_role", :"management_role";
GRANT SELECT, INSERT, UPDATE (retired) ON resource_ids TO :"identity_role", :"management_role";
GRANT INSERT ON management_events TO :"identity_role", :"management_role";

-- Management chooses mappings. Both services can apply a verified directory read.
GRANT SELECT ON directory_profile_mappings TO :"identity_role", :"management_role";
GRANT INSERT, UPDATE, DELETE ON directory_profile_mappings TO :"management_role";
GRANT SELECT, INSERT, UPDATE ON directory_profile_checks TO :"identity_role", :"management_role";
GRANT DELETE ON directory_profile_checks TO :"management_role";
GRANT INSERT, UPDATE (employee_id, department, job_title, employee_hire_date, revision)
    ON member_work_profiles TO :"identity_role";
GRANT INSERT, UPDATE (address, revision, updated_by, updated_at) ON member_emails TO :"identity_role";

-- Both services record employment evidence. Only management edits assignments.
GRANT SELECT, INSERT, UPDATE ON members, authentication_factors, member_auth_factor_bindings,
    feishu_memberships, dingtalk_identities, dingtalk_provisioning_guards TO :"identity_role", :"management_role";
REVOKE DELETE ON administrators, member_group_memberships, admission_members,
    oauth_api_scope_members FROM :"identity_role";
REVOKE UPDATE (revision) ON member_groups, member_admissions, oauth_api_scope_policies
    FROM :"identity_role";
GRANT DELETE ON administrators, member_group_memberships, admission_members,
    oauth_api_scope_members TO :"management_role";

GRANT SELECT ON oauth_api_scope_identities TO :"identity_role", :"management_role";
GRANT INSERT, UPDATE (retired) ON oauth_api_scope_identities TO :"management_role";
GRANT SELECT ON oauth_personal_consents, oauth_organization_consents TO :"identity_role", :"management_role";
GRANT INSERT, UPDATE (withdrawn_order) ON oauth_personal_consents TO :"identity_role";
GRANT UPDATE (withdrawn_order) ON oauth_personal_consents TO :"management_role";
GRANT DELETE ON oauth_api_verifier_policies, oauth_api_decisions TO :"management_role";
GRANT INSERT, UPDATE (withdrawn_order) ON oauth_organization_consents TO :"management_role";

-- Only Identity creates authentication requests, sessions, grants and tokens.
GRANT SELECT, INSERT, UPDATE, DELETE ON authentication_requests, authentication_sessions, browser_sign_ins,
    account_link_requests, oidc_grants, oidc_logout_sessions, phone_challenges,
    password_attempt_windows TO :"identity_role";
GRANT SELECT, INSERT, DELETE ON oidc_access_tokens, management_application_tokens,
    authentication_events TO :"identity_role";
REVOKE UPDATE ON oidc_refresh_tokens FROM :"identity_role";
GRANT SELECT, INSERT, DELETE ON oidc_refresh_tokens TO :"identity_role";
GRANT SELECT, INSERT ON oidc_grant_api_resources, dingtalk_events, feishu_events TO :"identity_role";
GRANT SELECT, INSERT, UPDATE (value) ON saml_name_ids TO :"identity_role", :"management_role";
GRANT SELECT, DELETE ON system_dingtalk_admissions TO :"identity_role";
-- Identity verifies current passwords and replaces existing hashes on self-service changes.
REVOKE UPDATE (authentication_factor_id) ON password_credentials FROM :"identity_role";
GRANT SELECT, UPDATE (salt, digest, iterations) ON password_credentials TO :"identity_role";
GRANT DELETE ON dingtalk_provisioning_guards TO :"identity_role";
GRANT UPDATE (authorization_status, authorization_revision, last_revocation_revision,
    directory_revision, authorization_verified_at, updated_at) ON dingtalk_applications TO :"identity_role";
GRANT UPDATE (authorization_status, authorization_revision, updated_at) ON feishu_applications TO :"identity_role";
-- PostgreSQL row locks require UPDATE on at least one column.
GRANT UPDATE (resource_kind) ON organizations, oidc_clients, saml_service_providers,
    oauth_api_resources TO :"identity_role";
GRANT UPDATE (last_used_at) ON oauth_api_verifiers TO :"identity_role";
GRANT UPDATE (id) ON oidc_access_tokens TO :"identity_role";

-- Management reads live evidence and can invalidate access inside a write.
GRANT SELECT ON authentication_events, management_events, management_application_tokens,
    oidc_access_tokens, oidc_grant_api_resources, oidc_logout_sessions, directory_grant_migrations TO :"management_role";
GRANT UPDATE (logged_out_at, next_attempt_at) ON oidc_logout_sessions TO :"management_role";
GRANT UPDATE (pending_review) ON directory_grant_migrations TO :"management_role";
GRANT SELECT (id) ON oidc_refresh_tokens TO :"management_role";
GRANT SELECT, UPDATE (revoked_at) ON authentication_sessions, oidc_grants TO :"management_role";
GRANT SELECT (data, consumed_at, revision), UPDATE (consumed_at, revision)
    ON authentication_requests TO :"management_role";
GRANT SELECT (member_id, data), DELETE ON account_link_requests TO :"management_role";

-- Management owns registration, policy changes, enrollment and password resets.
GRANT SELECT, INSERT, UPDATE (attempts, status, challenge_digest, account_id, key_id)
    ON service_enrollments TO :"management_role";
GRANT SELECT, INSERT, UPDATE (revoked_at) ON service_tokens TO :"identity_role";
GRANT SELECT ON service_tokens TO :"management_role";
GRANT SELECT ON continuing_policies TO :"identity_role";
GRANT SELECT, INSERT, UPDATE (scope_ids, presentations, max_days, approved_by, revision, withdrawn)
    ON continuing_policies TO :"management_role";
GRANT SELECT, INSERT, UPDATE (withdrawn_at) ON continuing_grants TO :"identity_role";
GRANT SELECT ON service_grants TO :"identity_role";
GRANT SELECT, INSERT, UPDATE (approved, revision, scope_id) ON service_grants TO :"management_role";
GRANT SELECT ON service_accounts, service_trust_bindings TO :"identity_role";
GRANT SELECT ON service_keys TO :"identity_role";
GRANT SELECT, INSERT, DELETE ON service_assertions TO :"identity_role";
GRANT SELECT, INSERT, UPDATE (retire_at, compromised) ON service_keys TO :"management_role";
GRANT DELETE ON management_application_tokens TO :"management_role";
GRANT SELECT, INSERT, UPDATE (trusted, revision) ON service_trust_bindings TO :"management_role";
GRANT SELECT, INSERT, UPDATE (display_name, status, revision, lifecycle_revision, client_id, client_status, client_revision)
    ON service_accounts TO :"management_role";
GRANT INSERT ON administrators, member_group_memberships, admission_members,
    oauth_api_scope_members, admission_losses, oauth_api_scope_losses TO :"management_role";
GRANT SELECT, INSERT ON organization_enrollments, member_updates, oauth_evidence_audiences TO :"management_role";
GRANT SELECT, INSERT, UPDATE (challenge, expires_at, verified_at, retired_at, suspended, review_revision, review_challenge, review_outcome) ON organization_domains TO :"management_role";
GRANT SELECT, INSERT, DELETE ON oauth_api_domain_bindings TO :"management_role";
GRANT SELECT ON oauth_api_domain_bindings, oauth_api_active_uris TO :"identity_role";
GRANT SELECT ON application_publishers TO :"management_role";
GRANT SELECT (application_id, name) ON application_publishers TO :"identity_role";
GRANT SELECT (authentication_factor_id), INSERT, UPDATE (salt, digest, iterations)
    ON password_credentials TO :"management_role";
GRANT SELECT (account_hash), DELETE ON password_attempt_windows TO :"management_role";
GRANT SELECT (provider_id), DELETE ON system_dingtalk_admissions, dingtalk_events TO :"management_role";
GRANT SELECT, INSERT, UPDATE ON member_work_profiles TO :"management_role";
GRANT SELECT, INSERT, UPDATE (field_key, label, revision) ON member_fields TO :"management_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON member_field_values TO :"management_role";
GRANT SELECT, INSERT, DELETE ON saml_attribute_mappings TO :"management_role";
GRANT SELECT ON saml_attribute_mappings, member_work_profiles, member_field_values TO :"identity_role";
GRANT SELECT (id, organization_id, label, field_key) ON member_fields TO :"identity_role";
GRANT INSERT, UPDATE ON organizations, organization_login_slugs, member_emails, member_admissions,
    authentication_providers, dingtalk_applications, feishu_applications, member_groups,
    management_application_identities, oidc_clients, saml_service_providers,
    oauth_api_resources, oauth_api_delegations, oauth_api_decisions, oauth_api_verifier_policies
    TO :"management_role";
GRANT UPDATE (revision) ON admission_losses, oauth_api_scope_losses TO :"management_role";
GRANT UPDATE (access) ON application_directory_grants TO :"management_role";
GRANT DELETE ON member_groups, member_admissions, dingtalk_identities, dingtalk_applications,
    feishu_applications TO :"management_role";
GRANT INSERT, DELETE ON admission_groups, application_directory_grants, application_withdrawals,
    oidc_visible_groups, saml_organization_approvals, saml_username_templates,
    oauth_api_verifier_organizations, oauth_api_scope_groups TO :"management_role";
GRANT INSERT, UPDATE, DELETE ON oidc_application_enablements, oidc_group_visibility,
    oidc_private_logout_destinations, saml_application_enablements, oauth_api_scope_policies,
    oauth_api_verifiers TO :"management_role";
COMMIT;
