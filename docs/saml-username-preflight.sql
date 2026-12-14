-- Read-only inventory for schema 52. A missing rule affects the
-- entire organization, so report it once even when it has no Members.
WITH participants AS (
    SELECT id AS app_id, organization_id FROM saml_service_providers
    UNION
    SELECT service_provider_id, organization_id FROM saml_application_enablements
), rules AS (
    SELECT p.app_id, p.organization_id, t.template
    FROM participants p JOIN saml_service_providers s ON s.id = p.app_id
    LEFT JOIN saml_username_templates t ON t.service_provider_id=p.app_id AND t.organization_id=p.organization_id
    WHERE s.retired_at IS NULL AND NOT s.data @> '{"allowMissingUsername": true}'
), checked AS (
    SELECT *, CASE WHEN coalesce(template, '') = '' THEN 'missing template'
                   WHEN length(template) > 73 OR template COLLATE "C" !~ '^([A-Za-z0-9][A-Za-z0-9._-]*)?[{]username[}][A-Za-z0-9._-]*$'
                   THEN 'invalid template' END AS problem
    FROM rules
), issues AS (
    SELECT app_id, organization_id, NULL::uuid AS member_id, problem AS reason
    FROM checked WHERE problem IS NOT NULL
    UNION ALL
    SELECT r.app_id, r.organization_id, m.id,
           CASE WHEN f.subject IS NULL THEN 'missing login username'
                WHEN f.subject COLLATE "C" !~ '^[a-z0-9][a-z0-9._-]{0,63}$' THEN 'invalid login username'
                WHEN length(replace(r.template, '{username}', f.subject)) > 64 THEN 'overlong Username'
           END
    FROM checked r JOIN members m ON m.organization_id = r.organization_id
    LEFT JOIN member_auth_factor_bindings b ON b.member_id = m.id
        AND b.organization_id = r.organization_id AND b.factor_type = 'password'
    LEFT JOIN authentication_factors f ON f.id = b.authentication_factor_id
        AND f.organization_id = r.organization_id
    WHERE r.problem IS NULL
)
SELECT resource_id(app_id,'app') AS app_id, resource_id(organization_id,'org') AS organization_id,
       resource_id(member_id,'mbr') AS member_id, reason FROM issues
WHERE reason IS NOT NULL ORDER BY app_id, organization_id, member_id;
