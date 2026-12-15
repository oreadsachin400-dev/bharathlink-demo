-- Stage 3 review candidate only. Not approved for execution. Preserve original Stage 2 evidence.
-- Run inside one transaction with reviewed migration and post-install assert_preserved(false).
-- Review only. Same connection, before the rehearsal savepoint.
-- Track every non-temporary relation, including existing pg_toast objects.
-- Compare by OID even if a relation is renamed or moved into another schema.
create temporary view phase2a_relations as
select c.oid,c.relname,c.relnamespace,n.nspname,c.relkind,c.relowner,c.relacl,
 c.relrowsecurity,c.relforcerowsecurity,c.reltoastrelid,c.relpersistence,
 i.indrelid,i.indisvalid,i.indisunique,i.indisprimary
from pg_class c join pg_namespace n on n.oid=c.relnamespace
left join pg_index i on i.indexrelid=c.oid
where n.nspname !~ '^pg_(toast_)?temp_';

create temporary table phase2a_original on commit drop as select * from pg_temp.phase2a_relations;
create unique index on phase2a_original(oid);

-- Attribute additions by catalogue links. A matching name alone is insufficient.
create temporary view phase2a_expected as
with fresh as (
 select c.* from pg_temp.phase2a_relations c
 where not exists(select from pg_temp.phase2a_original b where b.oid=c.oid)
 and c.relpersistence='p' and c.relowner=(select oid from pg_roles where rolname='postgres')
), parents as (
 select * from fresh where nspname='blid_call_test' and relkind='r' and relrowsecurity
 and relname in ('org','authority','log','nonces','secret','invites','calls','blocks')
), internal_storage as (
 select t.oid,p.relname as parent_name
 from parents p join fresh t on t.oid=p.reltoastrelid
 where p.relname in ('org','authority','log','nonces','secret','calls')
 and t.nspname='pg_toast' and t.relkind='t'
 and exists(select from pg_depend d where d.classid='pg_class'::regclass
  and d.objid=t.oid and d.objsubid=0 and d.refclassid='pg_class'::regclass
  and d.refobjid=p.oid and d.refobjsubid=0 and d.deptype='i')
 and not exists(select from pg_depend d where d.classid='pg_class'::regclass
  and d.objid=t.oid and d.refclassid='pg_class'::regclass and d.refobjid<>p.oid)
 and not exists(select from pg_class other where other.reltoastrelid=t.oid and other.oid<>p.oid)
), planned(parent_name,index_name) as (
 values ('org','org_pkey'),('org','org_name_key'),('org','org_domain_key'),
 ('org','org_phone_key'),('org','org_normal'),('authority','authority_pkey'),
 ('log','log_pkey'),('nonces','nonces_pkey'),('nonces','nonces_device_issued_idx'),
 ('nonces','call_budget'),('secret','secret_pkey'),('invites','invites_pkey'),
 ('calls','calls_pkey'),('blocks','blocks_pkey')
)
select oid,relname as parent_name,'table' as category from parents
union all
select i.oid,p.relname,'index' from parents p join fresh i on i.indrelid=p.oid
 join planned m on m.parent_name=p.relname and m.index_name=i.relname
 where i.relnamespace=p.relnamespace and i.relkind='i' and i.indisvalid
union all
select oid,parent_name,'toast' from internal_storage
union all
select i.oid,t.parent_name,'toast_index' from internal_storage t join fresh i on i.indrelid=t.oid
 where i.nspname='pg_toast' and i.relkind='i' and i.indisunique and i.indisvalid
 and exists(select from pg_depend d where d.classid='pg_class'::regclass
  and d.objid=i.oid and d.refclassid='pg_class'::regclass
  and d.refobjid=t.oid and d.deptype='a')
 and not exists(select from pg_depend d where d.classid='pg_class'::regclass
  and d.objid=i.oid and d.refclassid='pg_class'::regclass and d.refobjid<>t.oid);

create temporary view phase2a_relation_diff as
select coalesce(b.oid,a.oid) as oid,
 case when b.oid is null then 'ADDED' when a.oid is null then 'REMOVED' else 'MODIFIED' end as change,
 to_jsonb(b) as before_row,to_jsonb(a) as after_row
from pg_temp.phase2a_original b full join pg_temp.phase2a_relations a on a.oid=b.oid
where to_jsonb(b) is distinct from to_jsonb(a);


create temporary view phase2a_state as
with namespaces as (
 select oid,nspname,nspowner,nspacl from pg_namespace
 where nspname !~ '^pg_(toast_)?temp_' and nspname <> 'blid_call_test'
), inventory(item,val) as (
 select 'schemas',to_jsonb(n) from namespaces n
 union all select 'relations',jsonb_build_array(c.oid,c.relname,c.relnamespace,c.relowner,
  c.relacl,c.relrowsecurity,c.relforcerowsecurity)
  from pg_temp.phase2a_relations c
  where not exists(select from pg_temp.phase2a_expected e where e.oid=c.oid)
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
 where r.phase=7 and q.status='COMPLETED' and q.blid=r.a
 and q.finished_at>=r.ready_at and q.finished_at<r.deadline
 and md5(row_to_json(r)::text||row_to_json(q)::text)='f8f82eb3ae2f503190ef471611880e9e'
 and r.a<>r.b
 and (select count(*) from blid_core_v1_test.account_links l
 where l.blid in(r.a,r.b) and encode(sha256(convert_to(l.account_id::text||'|'||l.blid::text,'UTF8')),'hex')=case when l.blid=r.a then r.ha else r.hb end)=2
 )<>1 then raise exception 'Completed recovery checkpoint mismatch; abort without reset'; end if;
end $checkpoint$;

create function pg_temp.assert_preserved(restored boolean) returns void
language plpgsql set search_path='' as $$
declare changed text; differences jsonb; attributed jsonb;
begin
 -- After restoration no additions are permitted, even with a valid dependency.
 select jsonb_agg(to_jsonb(d) order by d.oid) into differences
 from pg_temp.phase2a_relation_diff d
 where restored or d.change<>'ADDED'
    or not exists(select from pg_temp.phase2a_expected e where e.oid=d.oid);
 if differences is not null then
  raise exception 'Unexpected relation changes: %',differences;
 end if;
 if not restored then
  select jsonb_agg(to_jsonb(e) order by e.oid) into attributed from pg_temp.phase2a_expected e;
  if (select count(*) from pg_temp.phase2a_expected)<>34
     or exists(select from pg_temp.phase2a_expected where category='toast_index'
               group by parent_name having count(*)<>1)
  then raise exception 'Incomplete Phase 2A relation inventory (expected 8 tables, 14 indexes and 6 TOAST pairs): %',attributed;
  end if;
 end if;
 select string_agg(coalesce(b.item,a.item),', ') into changed
 from pg_temp.phase2a_before b full join pg_temp.phase2a_state a using(item)
 where (b.rows_seen,b.fingerprint) is distinct from (a.rows_seen,a.fingerprint);
 if changed is not null then raise exception 'Pre-existing state changed in %',changed; end if;
 if restored and (to_regrole('blid_call_runtime') is not null or to_regnamespace('blid_call_test') is not null
   or exists(select from pg_proc where pronamespace='public'::regnamespace and proname='blid_test_call_v1'))
 then raise exception 'Rehearsal left Phase 2A objects'; end if;
end $$;
