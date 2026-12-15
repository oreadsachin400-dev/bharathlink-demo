-- REVIEW ONLY: Stage 3 atomic installation candidate. TEST fsdusofbpwdrdvgexxyw only.
-- Pinned migration blob 2b3ccacb6b51126e0284cce846decb1619d63d6f. No production use.
-- Keep API disabled until separate JWT and permission review.
begin;
set local lock_timeout='5s';
set local statement_timeout='120s';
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

-- fsdusofbpwdrdvgexxyw only. Apply atomically. No provider or real directory.
-- Single outer transaction required. Never reuse an existing principal.
do $preflight$
begin
 if current_user <> 'postgres' or session_user <> 'postgres'
    or current_setting('server_version_num')::int < 170000
    or coalesce(current_setting('createrole_self_grant',true),'') <> ''
    or to_regrole('blid_call_runtime') is not null
    or to_regnamespace('blid_call_test') is not null
    or exists(select from pg_proc where pronamespace='public'::regnamespace and proname='blid_test_call_v1')
    or (select count(*) from pg_auth_members where roleid='blid_v2_api_owner'::regrole
        or member='blid_v2_api_owner'::regrole) <> 1
    or not exists(select from pg_auth_members where member='postgres'::regrole
        and roleid='blid_v2_api_owner'::regrole and grantor='supabase_admin'::regrole
        and admin_option and not inherit_option and not set_option)
    or has_schema_privilege('blid_v2_api_owner','public','CREATE')
    then raise exception 'Phase 2A baseline mismatch'; end if;
end $preflight$;
create role blid_call_runtime nologin noinherit;
create schema blid_call_test;
revoke all on schema blid_call_test from public,anon,authenticated,service_role;
create table blid_call_test.org(
 id uuid primary key default gen_random_uuid(),
 name text unique not null check(name ~ '^TEST [A-Za-z ]{3,48}$'),
 category text not null check(category in ('GOVERNMENT','PSU','BANK','FINANCE','PRIVATE','MSME','LOCAL','HOSPITAL','EDUCATION','NGO','OTHER')),
 domain text unique not null check(domain ~ '^[a-z]+[.]invalid$'),
 phone text unique not null check(phone ~ '^00000[0-9]{3}00$'),
 branch text not null, dept text not null,
 state text not null default 'PENDING' check(state in ('PENDING','UNDER_REVIEW','VERIFIED','EXPIRED','SUSPENDED','REJECTED','REVOKED')),
 evidence text[] not null default '{}', reviewed timestamptz, expires timestamptz,
 check(state<>'VERIFIED' or (reviewed is not null and expires is not null and expires>reviewed
 and evidence && array['CIN','LLPIN','GSTIN','UDYAM','REGULATOR','GOV_DIRECTORY','REGISTRY']
 and evidence @> array['DOMAIN','PHONE','REPRESENTATIVE']
 and (category not in ('BANK','FINANCE') or 'REGULATOR'=any(evidence) is true)
 and (category not in ('GOVERNMENT','PSU') or 'GOV_DIRECTORY'=any(evidence) is true)))
);
create unique index org_normal on blid_call_test.org(lower(btrim(name)));
create table blid_call_test.authority(
 id uuid primary key default gen_random_uuid(), org uuid not null references blid_call_test.org,
 holder uuid not null references blid_core_v1_test.identities(blid),
 issuer uuid not null references blid_core_v1_test.identities(blid) check(issuer<>holder),
 parent uuid references blid_call_test.authority,
 designation text not null check(designation in ('ADMIN','EMPLOYEE','CARE','SALES','FRAUD','TEMPORARY','DELEGATE')),
 dept text not null, scope text not null check(scope in ('ADMIN','ORG_CALL')),
 issued timestamptz not null default clock_timestamp(), expires timestamptz not null, revoked timestamptz,
 check((designation='ADMIN')=(scope='ADMIN') and (parent is null)=(scope='ADMIN') and expires>issued)
);
create table blid_call_test.log(id uuid primary key default gen_random_uuid(), at_time timestamptz default clock_timestamp(),
 action text not null, ref uuid, actor uuid);
create table blid_call_test.nonces(like blid_sim_test.nonces including all);
create index call_budget on blid_call_test.nonces(owner_id,issued);
create table blid_call_test.secret(singleton boolean primary key check(singleton), k bytea not null);
insert into blid_call_test.secret values(true,extensions.gen_random_bytes(32));
create table blid_call_test.invites(
 id uuid primary key default gen_random_uuid(), recipient uuid not null, sid uuid not null, device uuid not null,
 sim uuid not null, until_at timestamptz not null, claimed boolean not null default false);
create table blid_call_test.calls(
 id uuid primary key, payload jsonb not null, spent timestamptz, reported boolean default false);
create table blid_call_test.blocks(recipient uuid,caller uuid, primary key(recipient,caller));
do $$ declare n text; begin
 foreach n in array array['org','authority','nonces','secret','invites','calls','log','blocks'] loop
 execute format('alter table blid_call_test.%I enable row level security',n);
 end loop;
end $$;
revoke all on all tables in schema blid_call_test from public,anon,authenticated,service_role;

-- Only the fresh gateway owner gets these policies. No key table policy.
grant usage on schema blid_call_test to blid_call_runtime;
grant select on blid_call_test.org, blid_call_test.authority to blid_call_runtime;
grant insert on blid_call_test.log to blid_call_runtime;
grant select,insert on blid_call_test.nonces, blid_call_test.invites,
 blid_call_test.calls, blid_call_test.blocks to blid_call_runtime;
grant update(used) on blid_call_test.nonces to blid_call_runtime;
grant update(claimed) on blid_call_test.invites to blid_call_runtime;
grant update(spent,reported) on blid_call_test.calls to blid_call_runtime;
do $policies$
declare n text;
begin
 foreach n in array array['org','authority','nonces','invites','calls','blocks'] loop
  execute format('create policy runtime_read on blid_call_test.%I for select to blid_call_runtime using (true)',n);
 end loop;
 foreach n in array array['log','nonces','invites','calls','blocks'] loop
  execute format('create policy runtime_append on blid_call_test.%I for insert to blid_call_runtime with check (true)',n);
 end loop;
 foreach n in array array['nonces','invites','calls'] loop
  execute format('create policy runtime_change on blid_call_test.%I for update to blid_call_runtime using (true) with check (true)',n);
 end loop;
end $policies$;

-- Operator-only synthetic review. Never accept arbitrary reviewer flags from clients.
create function blid_call_test.guard() returns trigger language plpgsql set search_path='' as $$
declare a blid_call_test.authority;
begin
 if not pg_try_advisory_xact_lock(137921,12026) then raise exception 'BUSY' using errcode='55P03'; end if;
 if tg_table_name='org' then
  if tg_op='INSERT' and new.state<>'PENDING' then raise exception 'PENDING_REQUIRED'; end if;
  if tg_op='UPDATE' and not (
   (old.state='PENDING' and new.state in ('UNDER_REVIEW','REJECTED')) or
   (old.state='UNDER_REVIEW' and new.state in ('VERIFIED','REJECTED')) or
   (old.state='VERIFIED' and new.state in ('EXPIRED','SUSPENDED','REVOKED')) or
   (old.state='SUSPENDED' and new.state='REVOKED')) then raise exception 'INVALID_STATE'; end if;
  if new.state='VERIFIED' then new.reviewed:=clock_timestamp(); end if;
 elsif tg_op='INSERT' then
  if not exists(select from blid_call_test.org o where o.id=new.org and o.state='VERIFIED'
     and o.dept=new.dept and o.expires>=new.expires and new.issued<=clock_timestamp())
     then raise exception 'ORG_DENIED'; end if;
  if new.parent is not null then
   select * into a from blid_call_test.authority where id=new.parent and org=new.org and dept=new.dept
    and holder=new.issuer and scope='ADMIN' and revoked is null and expires>=new.expires;
   if not found then raise exception 'ISSUER_DENIED'; end if;
  end if;
 elsif old.revoked is not null or new.revoked is null or
   (to_jsonb(new)-'revoked')<>(to_jsonb(old)-'revoked') then raise exception 'IMMUTABLE'; end if;
 insert into blid_call_test.log(action,ref) values(tg_table_name||'.'||tg_op,new.id);
 return new;
end $$;
create trigger org_review before insert or update on blid_call_test.org for each row execute function blid_call_test.guard();
create trigger authority_review before insert or update on blid_call_test.authority for each row execute function blid_call_test.guard();

-- Non-routable TEST numbers only. All contacts in a block share the review epoch.
insert into blid_call_test.org(name,category,domain,phone,branch,dept) values
 ('TEST River Bank','BANK','river.invalid','0000010100','Central','Care'),
 ('TEST Civic Office','GOVERNMENT','civic.invalid','0000010200','North','Services'),
 ('TEST Grove Works','MSME','grove.invalid','0000010300','East','Sales');
update blid_call_test.org set state='UNDER_REVIEW';
update blid_call_test.org set state='VERIFIED',expires=clock_timestamp()+interval '30 days',
 evidence=array['DOMAIN','PHONE','REPRESENTATIVE',case category when 'BANK' then 'REGULATOR'
 when 'GOVERNMENT' then 'GOV_DIRECTORY' else 'UDYAM' end];

create function blid_call_test.directory(q text) returns jsonb language sql volatile set search_path='' as $$
 select jsonb_build_object('status','DIRECTORY','entries',coalesce(jsonb_agg(r),'[]')) from (
 select name,category,branch,dept,domain,phone as callback,left(phone,8)||'01' as care,
 left(phone,8)||'02' as fraud,left(phone,8)||'03' as grievance,left(phone,8)||'04' as escalation,
 state,reviewed,expires from blid_call_test.org where state='VERIFIED' and reviewed<=clock_timestamp()
 and expires>clock_timestamp() and length(trim(q)) between 3 and 64 and
 (strpos(lower(name),lower(trim(q)))>0 or lower(trim(q))=domain or
 (q ~ '^00000[0-9]{3}0[0-4]$' and left(phone,8)=left(q,8))) order by name limit 3) r
$$;
create function blid_call_test.live(aid uuid,v uuid) returns boolean language sql volatile set search_path='' as $$
 select exists(select from blid_call_test.authority a join blid_call_test.org o on o.id=a.org
 join blid_call_test.authority p on p.id=a.parent and p.org=a.org and p.holder=a.issuer
 where a.id=aid and a.holder=v and a.scope='ORG_CALL' and a.dept=o.dept and p.dept=a.dept
 and p.scope='ADMIN' and o.state='VERIFIED' and p.revoked is null and a.revoked is null
 and least(o.expires,p.expires,a.expires)>clock_timestamp() and greatest(a.issued,p.issued,o.reviewed)<=clock_timestamp())
$$;
create function blid_call_test.mac(j jsonb) returns text language sql security definer set search_path='' as $$
 select encode(extensions.hmac(convert_to('fsdusofbpwdrdvgexxyw|CALL2A|'||j::text,'UTF8'),k,'sha256'),'hex')
 from blid_call_test.secret
$$;
create function blid_call_test.ready(v uuid,s uuid,d uuid,b uuid) returns boolean language sql volatile security definer set search_path='' as $$
 select exists(select from blid_core_v1_test.account_links l where l.blid=v and
 blid_sim_test.act(l.account_id,v,s,d,'USE',b,null)->>'status'='SIMULATED_ACCESS')
$$;

-- Single-use recipient invitation. The private envelope never travels to clients.
create function blid_call_test.act(v uuid,s uuid,d uuid,op text,ref uuid,code text)
returns jsonb language plpgsql set search_path='' as $$
declare
 no constant jsonb:='{"status":"DENIED"}'; i blid_call_test.invites;
 a blid_call_test.authority; o blid_call_test.org; j jsonb; cid uuid:=gen_random_uuid();
 t timestamptz:=clock_timestamp(); b uuid; who uuid;
begin
 if op='SEARCH' then return blid_call_test.directory(code); end if;
 if op='INVITE' then
  if not blid_call_test.ready(v,s,d,ref) then return '{"status":"SIM_REQUIRED"}'; end if;
  insert into blid_call_test.invites values(cid,v,s,d,ref,t+interval '60 seconds',false);
  return jsonb_build_object('status','INVITED','invite',cid);
 end if;
 if op='ISSUE' then
  if code !~ '^[0-9a-f-]{36}/[0-9a-f-]{36}$' or not blid_call_test.live(ref,v) then return no; end if;
  b:=split_part(code,'/',2)::uuid;
  select * into i from blid_call_test.invites where id=split_part(code,'/',1)::uuid and not claimed
    and recipient<>v and until_at>t for update;
  if not found or not blid_call_test.ready(v,s,d,b) or not blid_call_test.ready(i.recipient,i.sid,i.device,i.sim)
    or exists(select from blid_call_test.blocks where recipient=i.recipient and caller=v) then return no; end if;
  select * into a from blid_call_test.authority where id=ref;
  select * into o from blid_call_test.org where id=a.org;
  j:=jsonb_build_object('id',cid,'caller',v,'session',s,'device',d,'sim',b,'org',o.id,'authority',a.id,
   'role',a.designation,'department',a.dept,'recipient',i.recipient,'target',i.device,'sid',i.sid,'proof',i.sim,
   'iat',extract(epoch from t),'exp',extract(epoch from least(t+interval '45 seconds',i.until_at,a.expires,o.expires)),
   'purpose','Service follow-up');
  update blid_call_test.invites set claimed=true where id=i.id;
  insert into blid_call_test.calls(id,payload) values(cid,j);
  return jsonb_build_object('status','ISSUED','call',cid,'mac',blid_call_test.mac(j));
 end if;
 select payload into j from blid_call_test.calls where id=ref and payload->>'recipient'=v::text
   and payload->>'sid'=s::text and payload->>'target'=d::text for update;
 if not found then return no; end if;
 who:=(j->>'caller')::uuid;
 if op in ('BLOCK','REPORT') and exists(select from blid_call_test.calls where id=ref and spent is not null) then
  if op='BLOCK' then insert into blid_call_test.blocks values(v,who) on conflict do nothing;
  else update blid_call_test.calls set reported=true where id=ref; end if;
  return '{"status":"RECORDED"}';
 end if;
 if op<>'OPEN' or code is null or sha256(convert_to(code,'UTF8')) is distinct from sha256(convert_to(blid_call_test.mac(j),'UTF8'))
  or j->>'id'<>ref::text or extract(epoch from t) not between (j->>'iat')::numeric and (j->>'exp')::numeric
  or exists(select from blid_call_test.blocks where caller=who and recipient=v)
  or not blid_call_test.ready(v,s,d,(j->>'proof')::uuid)
  or not blid_call_test.ready(who,(j->>'session')::uuid,(j->>'device')::uuid,(j->>'sim')::uuid)
  then return no; end if;
 update blid_call_test.calls set spent=t where id=ref and spent is null;
 if not found then return no; end if;
 select * into o from blid_call_test.org where id=(j->>'org')::uuid;
 if not blid_call_test.live((j->>'authority')::uuid,who) then
  if o.state='REVOKED' or exists(select from blid_call_test.authority e join blid_call_test.authority p on p.id=e.parent
    where e.id=(j->>'authority')::uuid and (e.revoked is not null or p.revoked is not null)) then return '{"status":"REVOKED"}'; end if;
  return no;
 end if;
 return jsonb_build_object('status','AUTHENTICATED','source','SIMULATED_IN_APP','organisation',o.name,
 'organisationStatus',o.state,'role',j->>'role','department',o.dept,'branch',o.branch,'authority','CURRENT',
 'declaredPurpose',j->>'purpose','callback',o.phone,'expires',j->'exp');
end $$;
-- Fixed private bridges. The runtime never receives a device secret or a grant
-- on prior schemas. Identity comes only from the current verified session.
create function blid_call_test.context(d uuid)
returns table(person uuid,subject uuid,sid uuid)
language plpgsql volatile security definer set search_path='' as $$
begin
 person:=(blid_core_v1_test.read_my_profile_v2()->>'blid')::uuid;
 subject:=auth.uid(); sid:=(auth.jwt()->>'session_id')::uuid;
 if person is not null and blid_sim_test.allowed(person,d)
    and blid_core_v1_test.device_session_live(subject,sid)
    and (auth.jwt()->>'exp')::numeric>extract(epoch from clock_timestamp())
    and exists(select from blid_core_v1_test.device_keys k where k.id=d
        and k.account_id=subject and k.blid=person)
 then return next; end if;
end $$;
create function blid_call_test.device_proof(d uuid,v uuid,msg text,p_proof text)
returns boolean language sql volatile security definer set search_path='' as $$
 select exists(select from blid_core_v1_test.device_keys k where k.id=device_proof.d and k.blid=device_proof.v
  and k.account_id=auth.uid() and device_proof.p_proof ~ '^[a-f0-9]{64}$'
  and sha256(extensions.hmac(convert_to(device_proof.msg,'UTF8'),k.secret,'sha256'))=sha256(decode(device_proof.p_proof,'hex')))
$$;
create function blid_call_test.gateway(p_device uuid,p_op text,p_ref uuid,p_code text,p_nonce uuid,p_mac text)
returns jsonb language plpgsql volatile security definer set search_path='' as $$
declare
 no constant jsonb:='{"status":"DENIED","origin":"SYNTHETIC_TEST_ONLY"}';
 u uuid; s uuid; v uuid; h bytea; msg text; challenge uuid; result jsonb;
begin
 if p_op is null or p_op not in ('SEARCH','INVITE','ISSUE','OPEN','BLOCK','REPORT')
   or (p_op='SEARCH')<>(p_ref is null) or length(coalesce(p_code,''))>96
   or (p_op in ('SEARCH','ISSUE','OPEN'))<>(p_code is not null)
   or (p_op='OPEN' and p_code !~ '^[a-f0-9]{64}$')
   or (p_nonce is null)<>(p_mac is null) then return no; end if;
 if not pg_try_advisory_xact_lock(137921,12026) then return no; end if;
 select c.person,c.subject,c.sid into v,u,s from blid_call_test.context(p_device) c;
 if not found then return no; end if;
 h:=sha256(convert_to(coalesce(p_code,''),'UTF8'));
 if p_nonce is null then
   if (select count(*) from blid_call_test.nonces where owner_id=v
     and issued>clock_timestamp()-interval '1 minute')>=20 then return no; end if;
   insert into blid_call_test.nonces(subject,owner_id,sid,device,op,ref,digest)
     values(u,v,s,p_device,p_op,p_ref,h) returning id into challenge;
 else
   update blid_call_test.nonces set used=clock_timestamp()
    where id=p_nonce and subject=u and owner_id=v and sid=s and device=p_device
      and op=p_op and ref is not distinct from p_ref and digest=h and used is null
      and issued<=clock_timestamp() and issued+interval '60 seconds'>clock_timestamp()
    returning id into challenge;
   if not found then return no; end if;
 end if;
 msg:=concat_ws('|','BLID2A','fsdusofbpwdrdvgexxyw',v,u,s,p_device,p_op,
     coalesce(p_ref::text,'-'),encode(h,'hex'),challenge);
 if p_nonce is null then return jsonb_build_object('status','CHALLENGE','nonce',challenge,
   'message',msg,'origin','SYNTHETIC_TEST_ONLY'); end if;
 if p_mac !~ '^[a-f0-9]{64}$' or
    blid_call_test.device_proof(p_device,v,msg,p_mac) is not true then return no; end if;
 result:=blid_call_test.act(v,s,p_device,p_op,p_ref,p_code);
 insert into blid_call_test.log(action,actor,ref) values(p_op||'.'||(result->>'status'),v,p_ref);
 return result||jsonb_build_object('origin','SYNTHETIC_TEST_ONLY','telecom_verified',false,'identity_verified',false);
exception when lock_not_available or invalid_text_representation then return no;
end $$;
revoke all on all functions in schema blid_call_test from public,anon,authenticated,service_role;
grant execute on function blid_call_test.context(uuid),
 blid_call_test.device_proof(uuid,uuid,text,text), blid_call_test.ready(uuid,uuid,uuid,uuid),
 blid_call_test.mac(jsonb), blid_call_test.live(uuid,uuid), blid_call_test.directory(text),
 blid_call_test.act(uuid,uuid,uuid,text,uuid,text) to blid_call_runtime;
grant execute on function blid_call_test.gateway(uuid,text,uuid,text,uuid,text) to authenticated;
create function public.blid_test_call_v1(p_device uuid,p_op text,p_ref uuid,p_code text,p_nonce uuid,p_mac text)
returns jsonb language sql volatile security invoker set search_path=''
return blid_call_test.gateway(p_device,p_op,p_ref,p_code,p_nonce,p_mac);
revoke all on function public.blid_test_call_v1(uuid,text,uuid,text,uuid,text) from public,anon,authenticated,service_role;
grant execute on function public.blid_test_call_v1(uuid,text,uuid,text,uuid,text) to authenticated;
-- The public invoker stays with the executor. No CREATE grant on public.
-- PG17 gives the creator a separate ADMIN-only membership. Do not touch it.
-- Scope temporary SET to a new, transaction-local grant by this executor.
do $owner$
begin
 if pg_has_role('postgres','blid_call_runtime','SET')
    or (select count(*) from pg_auth_members where roleid='blid_call_runtime'::regrole
        and member='postgres'::regrole and admin_option and not inherit_option and not set_option
        and grantor<>'postgres'::regrole)<>1
    or exists(select from pg_auth_members where roleid='blid_call_runtime'::regrole
       and (member<>'postgres'::regrole or grantor='postgres'::regrole or inherit_option or set_option))
    then raise exception 'Unexpected new role grant'; end if;
 if not pg_has_role('postgres','blid_call_runtime','SET') then
  grant blid_call_runtime to postgres with set true, inherit false, admin false granted by postgres;
  grant create on schema blid_call_test to blid_call_runtime;
  alter function blid_call_test.gateway(uuid,text,uuid,text,uuid,text) owner to blid_call_runtime;
  revoke create on schema blid_call_test from blid_call_runtime;
  revoke blid_call_runtime from postgres granted by postgres;
 end if;
 if pg_has_role('postgres','blid_call_runtime','SET')
    or (select count(*) from pg_auth_members where roleid='blid_call_runtime'::regrole
        and member='postgres'::regrole and admin_option and not inherit_option and not set_option
        and grantor<>'postgres'::regrole)<>1
    or exists(select from pg_auth_members where roleid='blid_call_runtime'::regrole
        and (grantor='postgres'::regrole or inherit_option or set_option or member<>'postgres'::regrole))
    or exists(select from pg_roles where rolname='blid_call_runtime' and
        (rolcanlogin or rolinherit or rolsuper or rolbypassrls or rolcreaterole or rolcreatedb or rolreplication))
    or exists(select from pg_auth_members where member='blid_call_runtime'::regrole)
    or not exists(select from pg_proc where oid='blid_call_test.gateway(uuid,text,uuid,text,uuid,text)'::regprocedure
        and prosecdef and proowner='blid_call_runtime'::regrole)
    or has_table_privilege('blid_call_runtime','blid_call_test.secret','SELECT')
    or has_schema_privilege('blid_call_runtime','public','CREATE')
    or has_schema_privilege('blid_call_runtime','blid_call_test','CREATE')
    or has_schema_privilege('blid_call_runtime','blid_core_v1_test','USAGE,CREATE')
    or has_schema_privilege('blid_call_runtime','blid_sim_test','USAGE,CREATE')
    then raise exception 'Unexpected runtime privileges'; end if;
end $owner$;
notify pgrst, 'reload schema';

revoke execute on function public.blid_test_call_v1(uuid,text,uuid,text,uuid,text) from public,anon,authenticated,service_role;
grant blid_call_runtime to postgres with set true, inherit false, admin false granted by postgres;
set local role blid_call_runtime;
revoke execute on function blid_call_test.gateway(uuid,text,uuid,text,uuid,text) from public,anon,authenticated,service_role;
reset role;
revoke blid_call_runtime from postgres granted by postgres;
select pg_temp.assert_preserved(false);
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
do $release_hold$
begin
 if (select count(*) from pg_class where relnamespace='blid_call_test'::regnamespace and relkind='r' and relrowsecurity)<>8
 or (select count(*) from pg_policy p join pg_class c on c.oid=p.polrelid where c.relnamespace='blid_call_test'::regnamespace)<>14
 or exists(select from pg_roles r cross join pg_proc p where r.rolname in ('anon','authenticated','service_role') and p.oid in ('public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)'::regprocedure,'blid_call_test.gateway(uuid,text,uuid,text,uuid,text)'::regprocedure) and has_function_privilege(r.oid,p.oid,'EXECUTE'))
 then raise exception 'Stage 3 release hold mismatch'; end if;
end $release_hold$;
-- Deliberately rollback in candidate; replace only after explicit reviewed installation approval.
select 'REVIEW_CANDIDATE_ROLLBACK' as state;
rollback;
