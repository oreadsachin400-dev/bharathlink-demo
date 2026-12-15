-- Review only. Same connection, before the rehearsal savepoint.
-- Ignore only temporary namespaces and specifically named new objects.
create temporary view phase2a_state as
with namespaces as (
 select oid,nspname,nspowner,nspacl from pg_namespace
 where nspname !~ '^pg_(toast_)?temp_' and nspname <> 'blid_call_test'
), inventory(item,val) as (
 select 'schemas',to_jsonb(n) from namespaces n
 union all select 'relations',jsonb_build_array(c.oid,c.relname,c.relnamespace,c.relowner,
  c.relacl,c.relrowsecurity,c.relforcerowsecurity)
  from pg_class c join namespaces n on n.oid=c.relnamespace
 union all select 'columns',jsonb_build_array(a.attrelid,a.attnum,a.attacl)
  from pg_attribute a join pg_class c on c.oid=a.attrelid join namespaces n on n.oid=c.relnamespace
  where a.attacl is not null
 union all select 'functions',jsonb_build_array(p.oid,p.pronamespace,p.proname,p.proowner,
  p.proacl,p.prosecdef,p.proconfig,md5(p.prosrc))
  from pg_proc p join namespaces n on n.oid=p.pronamespace
  where not (n.nspname='public' and p.proname='blid_test_call_v1')
 union all select 'types',jsonb_build_array(t.oid,t.typowner,t.typacl)
  from pg_type t join namespaces n on n.oid=t.typnamespace
 union all select 'policies',to_jsonb(p) from pg_policy p
  join pg_class c on c.oid=p.polrelid join namespaces n on n.oid=c.relnamespace
 union all select 'defaults',to_jsonb(d) from pg_default_acl d
 union all select 'database',jsonb_build_array(oid,datdba,datacl) from pg_database where datname=current_database()
 union all select 'roles',jsonb_build_array(oid,rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,
  rolcanlogin,rolreplication,rolbypassrls,rolconfig) from pg_roles where rolname<>'blid_call_runtime'
 union all select 'memberships',to_jsonb(m) from pg_auth_members m
  where not exists (select from pg_roles r where r.rolname='blid_call_runtime' and r.oid=m.roleid)
 union all select 'account_links',to_jsonb(a) from blid_core_v1_test.account_links a
 union all select 'identities',to_jsonb(i) from blid_core_v1_test.identities i
 union all select 'devices',to_jsonb(d) from blid_core_v1_test.identity_devices d
 union all select 'device_events',to_jsonb(e) from blid_core_v1_test.device_events e
 union all select 'mobile_bindings',to_jsonb(b) from blid_core_v1_test.mobile_bindings b
 union all select 'recovery',to_jsonb(md5(row_to_json(r)::text||row_to_json(q)::text))
  from blid_core_v1_test.android_run r join blid_core_v1_test.recovery_requests q on q.id=r.recovery
)
select item,count(*) as rows_seen,encode(sha256(convert_to(
 string_agg(val::text,chr(10) order by val::text collate "C"),'UTF8')),'hex') as fingerprint
from inventory group by item;

create temporary table phase2a_before on commit drop as select * from pg_temp.phase2a_state;
do $checkpoint$
begin
 if (select count(*) from blid_core_v1_test.android_run r
     join blid_core_v1_test.recovery_requests q on q.id=r.recovery
     where q.status='PENDING' and r.phase=6
       and md5(row_to_json(r)::text||row_to_json(q)::text)='dbd21792a08b7e9e946f0ce236352f63')<>1
 then raise exception 'Recovery baseline changed. Stop and review without restoring or resetting it.'; end if;
end $checkpoint$;

create function pg_temp.assert_preserved(restored boolean) returns void
language plpgsql set search_path='' as $$
declare changed text;
begin
 select string_agg(coalesce(b.item,a.item),', ') into changed
 from pg_temp.phase2a_before b full join pg_temp.phase2a_state a using(item)
 where (b.rows_seen,b.fingerprint) is distinct from (a.rows_seen,a.fingerprint);
 if changed is not null then raise exception 'Pre-existing state changed in %',changed; end if;
 if restored and (to_regrole('blid_call_runtime') is not null or to_regnamespace('blid_call_test') is not null
   or exists(select from pg_proc where pronamespace='public'::regnamespace and proname='blid_test_call_v1'))
 then raise exception 'Rehearsal left Phase 2A objects'; end if;
end $$;
