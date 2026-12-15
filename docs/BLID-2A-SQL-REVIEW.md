# Phase 2A · SQL review required

**HOLD. No approval to install.** Target only Supabase TEST fsdusofbpwdrdvgexxyw. This document contains the complete proposed SQL and the separate emergency disable script. Read these as separate alternatives. Do not execute this document.

## Scope and permissions

* [Exact migration file](../supabase/sql/blid_call_phase2a_test.sql) SHA-256 `dcc5d6c5ea3ded4edf0fdd22359995192c9de2edf3d7b7152056890b828e1ec1`. The migration tool must supply one outer transaction. Any error must roll back the entire submission. For manual review the outer BEGIN and COMMIT are shown explicitly below. No partial installation.
* Eight new tables under blid_call_test. The SQL enables RLS on all eight. **Zero CREATE POLICY statements are intentional.** RLS denies ordinary clients by default. Schema usage and all direct table access are revoked for PUBLIC, anon, authenticated and service_role. No existing RLS policies change. No DELETE, DROP, TRUNCATE or update to existing account, session, device, SIM or recovery rows. Two UPDATEs act only on the three newly created organisation rows in the new schema.
* Three TEST listings have reserved .invalid domains and deliberately non-routable numbers. Evidence and the derived contact suffixes are fixtures. No real verification. No employee or authority is seeded. No BLID is issued. No client registration or approval RPC.
* Public RPC is SECURITY INVOKER owned by the existing non-login blid_v2_api_owner. The private gateway is SECURITY DEFINER owned by the migration executor with an empty search path. Its owner can bypass RLS. This is a privileged trust boundary. Only the pre-bound wrapper exposes it. The gateway and wrapper grant EXECUTE to authenticated. All private helpers remain closed to clients. The bootstrap temporarily grants postgres SET membership and the wrapper owner CREATE on public, then revokes both. Before activation confirm neither grant pre-exists, the owner is still non-login, and postgres is the migration executor. Stop on drift. Review the feasibility of a narrower definer owner separately.
* Private operators control evidence and first-admin issuance. Issuer references are synthetic assertions by that trusted operator. No live independent human approval system or issuer authentication is provided. The shared Phase 1D advisory lock serializes decisions. No external telecom or KYC service is called.
* The authenticated entry point exposes SEARCH, INVITE, ISSUE, OPEN, BLOCK and REPORT. SEARCH checks a trusted session and device without requiring call capability. INVITE, ISSUE and OPEN additionally use the existing Phase 1D gate. BLOCK and REPORT require an already opened record on the same session and device. No call media, real dialling, or PSTN origin assertion. The 20-challenge budget is per BLID per minute. A separate perimeter rate limit and key rotation/retention process are outstanding.

## Complete migration including transaction boundary

~~~sql
begin;
-- fsdusofbpwdrdvgexxyw only. Apply atomically. No provider or real directory.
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
create function blid_call_test.mac(j jsonb) returns text language sql set search_path='' as $$
 select encode(extensions.hmac(convert_to('fsdusofbpwdrdvgexxyw|CALL2A|'||j::text,'UTF8'),k,'sha256'),'hex')
 from blid_call_test.secret
$$;
create function blid_call_test.ready(v uuid,s uuid,d uuid,b uuid) returns boolean language sql volatile set search_path='' as $$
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
create function blid_call_test.gateway(p_device uuid,p_op text,p_ref uuid,p_code text,p_nonce uuid,p_mac text)
returns jsonb language plpgsql volatile security definer set search_path='' as $$
declare
 no constant jsonb:='{"status":"DENIED","origin":"SYNTHETIC_TEST_ONLY"}';
 u uuid; s uuid; v uuid; key_bytes bytea; h bytea; msg text; challenge uuid; result jsonb;
begin
 if p_op is null or p_op not in ('SEARCH','INVITE','ISSUE','OPEN','BLOCK','REPORT')
   or (p_op='SEARCH')<>(p_ref is null) or length(coalesce(p_code,''))>96
   or (p_op in ('SEARCH','ISSUE','OPEN'))<>(p_code is not null)
   or (p_op='OPEN' and p_code !~ '^[a-f0-9]{64}$')
   or (p_nonce is null)<>(p_mac is null) then return no; end if;
 v:=(blid_core_v1_test.read_my_profile_v2()->>'blid')::uuid;
 if v is null or not pg_try_advisory_xact_lock(137921,12026) then return no; end if;
 u:=auth.uid(); s:=(auth.jwt()->>'session_id')::uuid;
 if not blid_sim_test.allowed(v,p_device) or not blid_core_v1_test.device_session_live(u,s)
    or (auth.jwt()->>'exp')::numeric<=extract(epoch from clock_timestamp()) then return no; end if;
 select secret into key_bytes from blid_core_v1_test.device_keys
   where id=p_device and account_id=u and blid=v;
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
 if p_mac !~ '^[a-f0-9]{64}$' or sha256(extensions.hmac(convert_to(msg,'UTF8'),key_bytes,'sha256'))
    <>sha256(decode(p_mac,'hex')) then return no; end if;
 result:=blid_call_test.act(v,s,p_device,p_op,p_ref,p_code);
 insert into blid_call_test.log(action,actor,ref) values(p_op||'.'||(result->>'status'),v,p_ref);
 return result||jsonb_build_object('origin','SYNTHETIC_TEST_ONLY','telecom_verified',false,'identity_verified',false);
exception when lock_not_available or invalid_text_representation then return no;
end $$;
revoke all on all functions in schema blid_call_test from public,anon,authenticated,service_role;
grant execute on function blid_call_test.gateway(uuid,text,uuid,text,uuid,text) to authenticated;
create function public.blid_test_call_v1(p_device uuid,p_op text,p_ref uuid,p_code text,p_nonce uuid,p_mac text)
returns jsonb language sql volatile security invoker set search_path=''
return blid_call_test.gateway(p_device,p_op,p_ref,p_code,p_nonce,p_mac);
revoke all on function public.blid_test_call_v1(uuid,text,uuid,text,uuid,text) from public,anon,authenticated,service_role;
grant execute on function public.blid_test_call_v1(uuid,text,uuid,text,uuid,text) to authenticated;
grant blid_v2_api_owner to postgres with set true;
grant create on schema public to blid_v2_api_owner;
alter function public.blid_test_call_v1(uuid,text,uuid,text,uuid,text) owner to blid_v2_api_owner;
revoke create on schema public from blid_v2_api_owner;
revoke blid_v2_api_owner from postgres;
notify pgrst, 'reload schema';
commit;
~~~

## Rollback plan

Before commit abort the transaction on any mismatch. After commit stop writers and keep browser sign-in disabled. Use the separate disable script below only after confirmation. This is a reversible service shutdown that retains all evidence and audit rows. It does not remove the schema or reverse migration history.

~~~sql
-- REVIEW ONLY. Emergency disable AFTER activation, exclusively on fsdusofbpwdrdvgexxyw.
-- No data removal. No changes to prior gateways, RLS policies or identity records.
begin;
revoke execute on function public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)
 from public,anon,authenticated,service_role;
revoke execute on function blid_call_test.gateway(uuid,text,uuid,text,uuid,text)
 from public,anon,authenticated,service_role;
notify pgrst, 'reload schema';
commit;
~~~

Verify both EXECUTE privileges are false for authenticated and anon. Confirm HTTP denial and compare the account, recovery and device fingerprints. Let every outstanding challenge, invitation and call expire before a separately reviewed reopening. Keep the page in simulation mode. Any permanent removal would require separate review of complete destructive SQL. No such SQL is proposed.

[Separate rollback-only synthetic test suite](../supabase/review/blid_call_phase2a_test.sql) · [Results and limitations](BLID-2A-TEST.md)
