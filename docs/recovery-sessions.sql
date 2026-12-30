-- Run only against the isolated restored database, before starting any process.
-- This invalidates recovered browser sessions, grants and pending proofs. It
-- does not revoke offline JWTs or consuming applications' existing sessions.
BEGIN;
SET LOCAL lock_timeout = '5s';
SELECT pg_advisory_xact_lock(5065028,1);
DO $$
BEGIN
    IF (SELECT count(*) FROM memberid_schema) <> 1 OR
       (SELECT version FROM memberid_schema) NOT IN (26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63) THEN
        RAISE EXCEPTION 'Unsupported recovery schema';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_stat_activity
        WHERE datid = (SELECT oid FROM pg_database WHERE datname=current_database())
        AND pid <> pg_backend_pid()
        AND (backend_type = 'client backend' OR backend_type IS NULL)) THEN
        RAISE EXCEPTION 'Stop all restored installation clients before recovery';
    END IF;
END $$;
DO $$ BEGIN
    IF (SELECT version FROM memberid_schema) >= 62 THEN
        -- A snapshot can predate a Member withdrawal or policy reduction.
        UPDATE continuing_grants SET withdrawn_at=clock_timestamp() WHERE withdrawn_at IS NULL;
        UPDATE continuing_policies SET withdrawn=true, revision=revision+1 WHERE NOT withdrawn;
    END IF;
    IF (SELECT version FROM memberid_schema) >= 43 THEN
        DELETE FROM management_application_tokens;
    END IF;
    IF (SELECT version FROM memberid_schema) >= 61 THEN
        UPDATE organization_domains SET retired_at=clock_timestamp(),challenge=NULL
          WHERE verified_at IS NULL AND retired_at IS NULL;
        UPDATE oauth_personal_consents SET withdrawn_order=nextval('authentication_order') WHERE withdrawn_order IS NULL;
        UPDATE oauth_api_decisions SET preauthorized=false,offline_consent=false WHERE authority='consumer' AND preauthorized;
    END IF;
    IF (SELECT version FROM memberid_schema) >= 60 THEN
        -- Retain attribution and assertion replay reservations. The snapshot
        -- may predate a token revocation or the use of an invitation.
        UPDATE service_tokens SET revoked_at=clock_timestamp()
          WHERE revoked_at IS NULL AND expires_at>statement_timestamp();
        UPDATE service_enrollments SET status='cancelled', challenge_digest=NULL
          WHERE status='pending';
    END IF;
END $$;
DELETE FROM console_logins;
DELETE FROM console_sessions;
-- Consume pending proofs but retain request IDs until their normal expiry, so
-- recovery does not deliberately erase the retained SAML replay reservations.
UPDATE authentication_requests SET consumed_at=coalesce(consumed_at,clock_timestamp());
DELETE FROM phone_challenges;
DELETE FROM authentication_sessions;
COMMIT;
