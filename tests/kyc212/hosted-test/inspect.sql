with ns as (select oid from pg_namespace where nspname in ('gate195','auth212')),
 r as (select unnest(array['anon','authenticated','service_role','authenticator']) role_name)
select (select count(*) from pg_proc where pronamespace in (select oid from ns)) functions,
(select count(*) from pg_proc where pronamespace in (select oid from ns) and prosecdef) elevated,
(select count(*) from ns,r where has_schema_privilege(r.role_name,ns.oid,'USAGE')) schema_access,
(select count(*) from pg_proc p,r where p.pronamespace in (select oid from ns) and has_function_privilege(r.role_name,p.oid,'EXECUTE')) execute_access,
(select count(*) from pg_class t,r where t.relkind='r' and t.relnamespace in (select oid from ns) and (not t.relrowsecurity or has_table_privilege(r.role_name,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))) table_access,
(select count(*) from blid_core_v1_test.account_links) links,
(select count(*) from blid_core_v1_test.identities) identities,
(select count(*) from kyc_ledger_test.evidence) evidence,
(select count(*) from gate195.sessions) sessions;
