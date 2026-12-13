INSERT INTO members(id,organization_id,display_name)
    SELECT 'mbr_00jsckx0jw4bb31md670kvqht67',id,'Recovery fixture' FROM organizations;
INSERT INTO authentication_factors(id,type,namespace,subject)
    SELECT 'af_00jsckx0jw4bb31md670kvqht68','password',organization_id,'fixture' FROM members;
INSERT INTO member_auth_factor_bindings(member_id,organization_id,authentication_factor_id,factor_type)
    SELECT m.id,m.organization_id,f.id,f.type FROM members m CROSS JOIN authentication_factors f;
INSERT INTO management_events(actor,organization_id,member_id,action,changes)
    SELECT 'fixture',organization_id,id,'member.created','{}' FROM members;
INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data)
    SELECT 'app_00jsckx0jw4bb31md670kvqht69','https://sp.example.test',id,1,'{}' FROM organizations;
INSERT INTO authentication_requests(id,protocol,saml_service_provider_id,saml_request_id,client_id,data,expires_at,consumed_at)
    VALUES ('00000000-0000-4000-8000-000000000001','saml','app_00jsckx0jw4bb31md670kvqht69','pending-id','','{}',now()+interval '1 day',NULL),
           ('00000000-0000-4000-8000-000000000002','saml','app_00jsckx0jw4bb31md670kvqht69','used-id','','{}',now()+interval '1 day','2000-01-01 UTC');
INSERT INTO authentication_requests(id,client_id,data,code_hash,expires_at)
    VALUES ('00000000-0000-4000-8000-000000000003','app_00jsckx0jw4bb31md670kvqht67','{}','fixture-code-hash',now()+interval '1 day');
INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
    VALUES ('00000000-0000-4000-8000-000000000004','session-hash','{}',now()+interval '1 day',now()+interval '2 days');
INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at)
    VALUES ('00000000-0000-4000-8000-000000000005','app_00jsckx0jw4bb31md670kvqht67','00000000-0000-4000-8000-000000000004','{}',now()+interval '1 day',now()+interval '2 days');
INSERT INTO oidc_access_tokens(id,grant_id,data,expires_at) VALUES ('00000000-0000-4000-8000-000000000007','00000000-0000-4000-8000-000000000005','{}',now()+interval '1 day');
INSERT INTO oidc_refresh_tokens(id,secret_hash,grant_id,data,created_at) VALUES ('00000000-0000-4000-8000-000000000006','refresh-hash','00000000-0000-4000-8000-000000000005','{}',now());
INSERT INTO console_logins(state_hash,browser_hash,verifier,nonce,return_to,expires_at)
    VALUES ('state','browser','verifier','nonce','/',now()+interval '1 day');
INSERT INTO console_sessions(secret_hash,grant_id,member_id,csrf,expires_at,absolute_expires_at)
    SELECT 'console','00000000-0000-4000-8000-000000000005',id,'csrf',now()+interval '1 day',now()+interval '2 days' FROM members;
INSERT INTO account_link_requests(id,session_id,data,state,expires_at)
    VALUES ('00000000-0000-4000-8000-000000000008','00000000-0000-4000-8000-000000000004','{}','ready',now()+interval '1 day');
INSERT INTO phone_challenges(id,phone_number,binding_hash,browser_hash,source_hash,client_hash,code_mac,created_at,expires_at)
    SELECT 'challenge','+12025550101',hash,hash,hash,hash,hash,now(),now()+interval '1 day'
    FROM (SELECT decode(repeat('00',32),'hex') AS hash) fixture;
