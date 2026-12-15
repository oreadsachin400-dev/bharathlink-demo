-- TEST ONLY fsdusofbpwdrdvgexxyw. Separate approval required.
-- Entire file in a single session with stop-on-error. Never submit as a migration.
begin;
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
     where q.status='PENDING' and r.phase=6
       and md5(row_to_json(r)::text||row_to_json(q)::text)='dbd21792a08b7e9e946f0ce236352f63')<>1
 then raise exception 'Recovery baseline changed. Stop and review without restoring or resetting it.'; end if;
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

savepoint before_phase2a;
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

select pg_temp.assert_preserved(false);
savepoint before_synthetic_rows;
-- Installed-version fixture suite. Use the generated rehearsal before installation.
create temp table passed(name text primary key) on commit drop;
grant insert on passed to authenticated;
create function pg_temp.ok(label text, good boolean) returns void language plpgsql as $$
begin
 if good is not true then raise exception 'FAIL %',label; end if;
 insert into pg_temp.passed values(label);
end $$;
create function pg_temp.call_sim(d uuid,k bytea,op text,b uuid default null,qr text default null)
returns jsonb language plpgsql set search_path='' as $$
declare c jsonb;
begin
 c:=public.blid_test_sim_v1(d,op,b,qr,null,null);
 if c->>'status' is distinct from 'CHALLENGE' then return c; end if;
 return public.blid_test_sim_v1(d,op,b,qr,(c->>'nonce')::uuid,
   encode(extensions.hmac(convert_to(c->>'message','UTF8'),k,'sha256'),'hex'));
end $$;
create function pg_temp.call_org(d uuid,k bytea,op text,b uuid default null,qr text default null)
returns jsonb language plpgsql set search_path='' as $$
declare c jsonb; switch_role boolean:=current_user='postgres';
begin
 if switch_role then set local role authenticated; end if;
 c:=public.blid_test_call_v1(d,op,b,qr,null,null);
 if c->>'status'='CHALLENGE' then
  c:=public.blid_test_call_v1(d,op,b,qr,(c->>'nonce')::uuid,
    encode(extensions.hmac(convert_to(c->>'message','UTF8'),k,'sha256'),'hex'));
 end if;
 if switch_role then set local role postgres; end if;
 return c;
end $$;
do $$
declare
 u uuid:=gen_random_uuid(); w uuid:=gen_random_uuid(); v uuid:=gen_random_uuid(); z uuid:=gen_random_uuid();
 s uuid:=gen_random_uuid(); web uuid:=gen_random_uuid(); foreign_s uuid:=gen_random_uuid(); dead uuid:=gen_random_uuid();
 d uuid:=gen_random_uuid(); desk uuid:=gen_random_uuid(); other uuid:=gen_random_uuid(); moved uuid:=gen_random_uuid();
 k bytea:=extensions.gen_random_bytes(32); kw bytea:=extensions.gen_random_bytes(32);
 m uuid:=gen_random_uuid(); m2 uuid:=gen_random_uuid(); recycled uuid:=gen_random_uuid();
 a uuid:=gen_random_uuid(); a2 uuid:=gen_random_uuid(); ev uuid:=gen_random_uuid();
 x uuid; y uuid; temp_id uuid:=gen_random_uuid(); cred uuid:=gen_random_uuid(); rid uuid; n uuid; data jsonb; c jsonb;
 claims jsonb; browser_claims jsonb; mac text; qr text; lid uuid; sig text;
 org1 uuid; org2 uuid; bad uuid; adm uuid:=gen_random_uuid(); emp uuid:=gen_random_uuid();
 inv uuid; ticket jsonb; target jsonb; reviewer uuid:=gen_random_uuid(); allowed_until timestamptz:=now()+interval '15 minutes';
begin
 insert into auth.users(id,is_anonymous,email_confirmed_at) values(u,false,now()),(w,false,now());
 insert into auth.sessions(id,user_id,created_at) values(s,u,now()),(web,u,now()),(foreign_s,w,now()),(dead,u,now());
 insert into auth.refresh_tokens(session_id,user_id,token,revoked)
  select id,user_id::text,gen_random_uuid()::text,id=dead from auth.sessions where id in(s,web,foreign_s,dead);
 insert into blid_core_v1_test.identities(blid,synthetic_subject) values(v,gen_random_uuid()),(z,gen_random_uuid());
 insert into blid_core_v1_test.account_links(account_id,blid) values(u,v),(w,z);
 insert into blid_core_v1_test.identity_devices(device_token,blid) values(d,v),(desk,v),(other,z),(moved,v);
 insert into blid_core_v1_test.device_keys(id,account_id,blid,secret) values(d,u,v,k),(desk,u,v,kw),(other,w,z,kw),(moved,u,v,extensions.gen_random_bytes(32));
 insert into blid_core_v1_test.mobile_bindings(id,blid,number_token) values(m,v,recycled),(m2,z,gen_random_uuid());
 insert into blid_sim_test.channels values(d,'SIMULATED_NATIVE'),(desk,'WEB'),(other,'SIMULATED_NATIVE'),(moved,'SIMULATED_NATIVE');
 claims:=jsonb_build_object('role','authenticated','aud','authenticated','is_anonymous',false,
  'iss','https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1','exp',extract(epoch from now())+300,'sub',u,'session_id',s);
 browser_claims:=claims||jsonb_build_object('session_id',web);
 perform set_config('request.jwt.claims',claims::text,true);

 select id into org1 from blid_call_test.org where category='BANK';
 select id into org2 from blid_call_test.org where category='MSME';
 insert into blid_core_v1_test.identities(blid,synthetic_subject) values(reviewer,gen_random_uuid());
 perform pg_temp.ok('runtime policies only',(select count(*)=14 and
   bool_and(roles=array['blid_call_runtime'::name] and tablename<>'secret')
   from pg_policies where schemaname='blid_call_test'));
 perform pg_temp.ok('definer owner',(select prosecdef and proowner='blid_call_runtime'::regrole
   and proconfig @> array['search_path=""'] from pg_proc where oid=
   'blid_call_test.gateway(uuid,text,uuid,text,uuid,text)'::regprocedure));
 perform pg_temp.ok('invoker stays with executor',(select not prosecdef and proowner='postgres'::regrole
   from pg_proc where oid='public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)'::regprocedure));
 perform pg_temp.ok('runtime limited',not exists(select from pg_roles where rolname='blid_call_runtime'
   and (rolcanlogin or rolsuper or rolcreaterole or rolcreatedb or rolinherit or rolbypassrls or rolreplication)));
 perform pg_temp.ok('no client runtime membership',not exists(select from pg_auth_members
   where member='blid_call_runtime'::regrole or (roleid='blid_call_runtime'::regrole and
    (member<>'postgres'::regrole or inherit_option or set_option or grantor='postgres'::regrole))));
 perform pg_temp.ok('no key access',not has_table_privilege('blid_call_runtime','blid_call_test.secret','SELECT')
   and not has_table_privilege('blid_call_runtime','blid_core_v1_test.device_keys','SELECT'));
 perform pg_temp.ok('no registry writes',not has_table_privilege('blid_call_runtime','blid_call_test.org','INSERT,UPDATE,DELETE')
   and not has_table_privilege('blid_call_runtime','blid_call_test.authority','INSERT,UPDATE,DELETE'));
 perform pg_temp.ok('no envelope changes',not has_column_privilege('blid_call_runtime','blid_call_test.calls','payload','UPDATE'));
 perform pg_temp.ok('private adapters closed',not exists(select from pg_proc f cross join pg_roles r
   where f.pronamespace='blid_call_test'::regnamespace and f.proname<>'gateway'
   and r.rolname in ('anon','authenticated','service_role') and has_function_privilege(r.oid,f.oid,'EXECUTE')));
 perform pg_temp.ok('service role denied',not has_function_privilege('service_role','public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)','execute'));
 perform pg_temp.ok('public invoker',(select not prosecdef from pg_proc where oid='public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)'::regprocedure));
 perform pg_temp.ok('registry verified',org1 is not null and org2 is not null);
 perform pg_temp.ok('private RLS',(select count(*)=8 and bool_and(relrowsecurity) from pg_class where relnamespace='blid_call_test'::regnamespace and relkind='r'));
 perform pg_temp.ok('directory write blocked',not has_table_privilege('authenticated','blid_call_test.org','UPDATE'));
 perform pg_temp.ok('employee write blocked',not has_table_privilege('authenticated','blid_call_test.authority','INSERT'));
 perform pg_temp.ok('keys private',not has_table_privilege('authenticated','blid_call_test.secret','SELECT'));
 insert into blid_call_test.org(name,category,domain,phone,dept,branch)
 values('TEST Mirror','PRIVATE','mirror.invalid','0000010400','Care','West') returning id into bad;
 perform pg_temp.ok('unverified hidden',blid_call_test.directory('Mirror')->'entries'='[]');
 begin
  insert into blid_call_test.org(name,category,domain,phone,dept,branch)
  values('TEST River Bank','PRIVATE','other.invalid','0000010500','Care','West');
  raise exception 'duplicate accepted'; exception when unique_violation then perform pg_temp.ok('impersonation',true);
 end;
 update blid_call_test.org set state='UNDER_REVIEW' where id=bad;
 begin
  update blid_call_test.org set state='VERIFIED',expires=allowed_until,evidence=array['CIN'] where id=bad;
  raise exception 'single proof accepted';
 exception when check_violation then perform pg_temp.ok('single proof rejected',true); end;
 insert into blid_call_test.authority(id,org,holder,issuer,designation,dept,scope,expires)
 values(adm,org1,z,reviewer,'ADMIN','Care','ADMIN',allowed_until);
 begin
  insert into blid_call_test.authority(org,holder,issuer,designation,dept,scope,expires)
  values(org1,v,v,'ADMIN','Care','ADMIN',allowed_until);
  raise exception 'self accepted';
 exception when check_violation then perform pg_temp.ok('self approval denied',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(org2,v,z,adm,'CARE','Sales','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('cross org',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(org1,v,reviewer,adm,'CARE','Care','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('unapproved issuer',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(org1,v,z,adm,'CARE','Sales','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('department mismatch',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(org1,v,z,adm,'ADMIN','Care','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('role escalation',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(bad,v,z,adm,'CARE','Care','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('pending org',true); end;

 insert into blid_call_test.authority(id,org,holder,issuer,parent,designation,dept,scope,expires)
 values(emp,org1,v,z,adm,'CARE','Care','ORG_CALL',allowed_until);
 perform pg_temp.ok('authority live',blid_call_test.live(emp,v));
 perform pg_temp.ok('admin cannot call',not blid_call_test.live(adm,z));
 perform pg_temp.ok('different holder',not blid_call_test.live(emp,z));
 perform pg_temp.ok('anon denied',not has_function_privilege('anon','public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)','execute'));
 perform pg_temp.ok('no private schema',not has_schema_privilege('authenticated','blid_call_test','usage'));
 set local role authenticated;
 data:=pg_temp.call_org(d,k,'SEARCH',null,'River');
 perform pg_temp.ok('signed search',data->'entries'->0->>'name'='TEST River Bank');
 perform pg_temp.ok('no private fields',data::text !~* 'blid|holder|secret|issuer|subject|aadhaar|@');
 perform pg_temp.ok('website lookup',pg_temp.call_org(d,k,'SEARCH',null,'river.invalid')->'entries'->0->>'callback'='0000010100');
 perform pg_temp.ok('number not proof',pg_temp.call_org(d,k,'SEARCH',null,'0000010100')->>'status'='DIRECTORY');
 perform pg_temp.ok('wildcards',pg_temp.call_org(d,k,'SEARCH',null,'%%%')->'entries'='[]');
 perform pg_temp.ok('no verify operation',pg_temp.call_org(d,k,'VERIFIED')->>'status'='DENIED');
 perform pg_temp.ok('missing SIM',pg_temp.call_org(d,k,'INVITE',m)->>'status'='SIM_REQUIRED');
 c:=public.blid_test_call_v1(d,'SEARCH',null,'River',null,null);
 n:=(c->>'nonce')::uuid;
 mac:=encode(extensions.hmac(convert_to(c->>'message','UTF8'),k,'sha256'),'hex');
 perform pg_temp.ok('substituted search denied',public.blid_test_call_v1(d,'SEARCH',null,'Grove',n,mac)->>'status'='DENIED');
 perform pg_temp.ok('challenge accepted',public.blid_test_call_v1(d,'SEARCH',null,'River',n,mac)->>'status'='DIRECTORY');
 perform pg_temp.ok('challenge replay denied',public.blid_test_call_v1(d,'SEARCH',null,'River',n,mac)->>'status'='DENIED');
 perform pg_temp.ok('wrong device key',pg_temp.call_org(d,kw,'SEARCH',null,'River')->>'status'='DENIED');
 reset role;
 x:=blid_sim_test.stage(v,m,d,1,'PHYSICAL',a);
 y:=blid_sim_test.stage(z,m2,other,1,'PHYSICAL',a2);
 perform blid_sim_test.observe(x,a,gen_random_uuid(),1,'PRESENT',clock_timestamp());
 perform blid_sim_test.observe(y,a2,gen_random_uuid(),1,'PRESENT',clock_timestamp());
 perform pg_temp.ok('caller SIM',pg_temp.call_sim(d,k,'BIND',x)->>'status'='BOUND');
 target:=claims||jsonb_build_object('sub',w,'session_id',foreign_s);
 perform set_config('request.jwt.claims',target::text,true);
 perform pg_temp.ok('receiver SIM',pg_temp.call_sim(other,kw,'BIND',y)->>'status'='BOUND');
 inv:=(pg_temp.call_org(other,kw,'INVITE',y)->>'invite')::uuid;
 perform pg_temp.ok('recipient invite',inv is not null);
 perform set_config('request.jwt.claims',claims::text,true);
 ticket:=pg_temp.call_org(d,k,'ISSUE',emp,inv||'/'||x);
 perform pg_temp.ok('call issued',ticket->>'status'='ISSUED');
 rid:=(ticket->>'call')::uuid; sig:=ticket->>'mac';
 perform pg_temp.ok('invite replay',pg_temp.call_org(d,k,'ISSUE',emp,inv||'/'||x)->>'status'='DENIED');
 perform pg_temp.ok('wrong recipient',pg_temp.call_org(d,k,'OPEN',rid,sig)->>'status'='DENIED');
 perform set_config('request.jwt.claims',(target||jsonb_build_object('session_id',web))::text,true);
 perform pg_temp.ok('wrong session',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
 perform set_config('request.jwt.claims',target::text,true);
 insert into auth.sessions(id,user_id,created_at) values(temp_id,w,now());
 insert into auth.refresh_tokens(session_id,user_id,token,revoked) values(temp_id,w::text,gen_random_uuid()::text,false);
 perform set_config('request.jwt.claims',(target||jsonb_build_object('session_id',temp_id))::text,true);
 perform pg_temp.ok('same recipient wrong live session',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
 perform set_config('request.jwt.claims',target::text,true);
 perform pg_temp.ok('forged signature',pg_temp.call_org(other,kw,'OPEN',rid,repeat('0',64))->>'status'='DENIED');
 begin
  update blid_call_test.calls set payload=payload||'{"role":"ADMIN"}' where id=rid;
  perform pg_temp.ok('tamper probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('modified payload',true); end;
 begin
  update blid_core_v1_test.identity_devices set revoked_at=clock_timestamp() where device_token=d;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('revoked caller device',true); end;
 begin
  update blid_call_test.authority set revoked=clock_timestamp() where id=emp;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='REVOKED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('revoked employee',true); end;
 begin
  update blid_call_test.authority set revoked=clock_timestamp() where id=adm;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='REVOKED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('revoked administrator',true); end;
 begin
  update blid_call_test.org set state='SUSPENDED' where id=org1;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('org suspended',true); end;
 begin
  update blid_call_test.org set state='REVOKED' where id=org1;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='REVOKED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('org revoked',true); end;
 begin
  update blid_call_test.calls set payload=payload||'{"exp":1}' where id=rid;
  select blid_call_test.mac(payload) into mac from blid_call_test.calls where id=rid;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,mac)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('expired evidence',true); end;
 begin
  perform blid_sim_test.observe(x,a,gen_random_uuid(),2,'REMOVED',clock_timestamp());
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('SIM removed',true); end;

 insert into blid_call_test.authority(id,org,holder,issuer,parent,designation,dept,scope,issued,expires)
 values(cred,org1,v,z,adm,'TEMPORARY','Care','ORG_CALL',clock_timestamp(),clock_timestamp()+interval '0.1 seconds');
 perform pg_sleep(0.12);
 perform pg_temp.ok('expired authority',not blid_call_test.live(cred,v));
 set local role authenticated;
 data:=pg_temp.call_org(other,kw,'OPEN',rid,sig);
 perform pg_temp.ok('signed call',data->>'status'='AUTHENTICATED' and data->>'authority'='CURRENT');
 perform pg_temp.ok('no personal data',data::text !~* 'blid|holder|secret|issuer|subject|aadhaar|@|[0-9a-f]{8}-');
 perform pg_temp.ok('replay',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
 perform pg_temp.ok('report',pg_temp.call_org(other,kw,'REPORT',rid)->>'status'='RECORDED');
 perform pg_temp.ok('block',pg_temp.call_org(other,kw,'BLOCK',rid)->>'status'='RECORDED');
 inv:=(pg_temp.call_org(other,kw,'INVITE',y)->>'invite')::uuid;
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('blocked caller',inv is not null and pg_temp.call_org(d,k,'ISSUE',emp,inv||'/'||x)->>'status'='DENIED');
 for n in 1..20 loop data:=pg_temp.call_org(d,k,'SEARCH',null,'River'); end loop;
 perform pg_temp.ok('budget',data->>'status'='DENIED');
 reset role;
 perform pg_temp.ok('BLIDs intact',(select count(*)=2 from blid_core_v1_test.account_links where (account_id,blid) in ((u,v),(w,z))));
end $$;
select count(*) as passed from passed;

rollback to savepoint before_synthetic_rows;
select pg_temp.assert_preserved(false);
rollback to savepoint before_phase2a;
select pg_temp.assert_preserved(true);
select 'RESTORED' as state, count(*) as matched_categories from pg_temp.phase2a_before;
rollback;
