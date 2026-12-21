-- Read-only inventory for the schema 60 renewal cutover. Run before changing registrations.
-- Counts describe stored evidence, never current authorization to use a credential.
WITH clients AS (
    SELECT client_id,
           coalesce((registration->>'grantIdleMinutes')::int, 0) <> 0 OR
           coalesce((registration->>'grantMaxAgeMinutes')::int, 0) <> 0 AS custom_limit,
           registration @> '{"sessionRefresh":true}' AS session_only
    FROM oidc_clients
), pending AS (
    SELECT r.client_id, count(*) FILTER (WHERE code_hash IS NULL) AS requests,
           count(*) FILTER (WHERE code_hash IS NOT NULL) AS codes
    FROM authentication_requests r JOIN clients c USING (client_id)
    WHERE r.protocol='oidc' AND r.consumed_at IS NULL AND r.expires_at > now()
      AND (c.custom_limit OR c.session_only OR r.data @> '{"sessionRefresh":true}'
           OR r.data->'scopes' ? 'offline_access')
    GROUP BY r.client_id
), families AS (
    SELECT grant_id, count(*) FILTER (WHERE consumed_at IS NOT NULL) AS consumed
    FROM oidc_refresh_tokens GROUP BY grant_id
), impact AS (
    SELECT g.client_id, f.consumed,
           CASE
               WHEN g.revoked_at IS NOT NULL OR s.revoked_at IS NOT NULL
                 OR least(g.expires_at, g.absolute_expires_at, s.absolute_expires_at) <= now()
                   THEN 'inactive'
               WHEN c.client_id IS NULL THEN 'missing_registration'
               WHEN c.custom_limit OR g.data @> '{"sessionRefresh":true}'
                 OR g.data->'scopes' ? 'offline_access' OR f.grant_id IS NOT NULL
                   THEN 'reauthorize'
               ELSE 'unchanged'
           END AS disposition
    FROM oidc_grants g JOIN authentication_sessions s ON s.id=g.session_id
    LEFT JOIN clients c ON c.client_id=g.client_id
    LEFT JOIN families f ON f.grant_id=g.id
), totals AS (
    SELECT client_id,
           count(*) FILTER (WHERE disposition='reauthorize') AS reauthorize,
           count(*) FILTER (WHERE disposition='unchanged') AS unchanged,
           count(*) FILTER (WHERE disposition='inactive') AS inactive,
           count(*) FILTER (WHERE disposition='missing_registration') AS missing_registration,
           sum(consumed) AS consumed_tokens
    FROM impact GROUP BY client_id
)
SELECT client_id, c.custom_limit, c.session_only,
       coalesce(p.requests,0) AS restart_requests, coalesce(p.codes,0) AS restart_codes,
       coalesce(t.reauthorize,0) AS reauthorize, coalesce(t.unchanged,0) AS unchanged,
       coalesce(t.inactive,0) AS inactive, coalesce(t.missing_registration,0) AS missing_registration,
       coalesce(t.consumed_tokens,0)::bigint AS consumed_tokens
FROM clients c FULL JOIN totals t USING (client_id)
LEFT JOIN pending p USING (client_id)
ORDER BY client_id;
