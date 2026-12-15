# Phase 2A · corrected ownership proposal

**On hold.** Source changes only for fsdusofbpwdrdvgexxyw. No Stage 2 or Stage 3 authorisation. The original 59 offline passes describe the previous version only.

## Device proof correction

The Stage 2 attempt at fc82f3c stopped with PostgreSQL 42883 before the assertions. The text input collided with the Phase 1C UUID column device_keys.proof. The helper now binds the hex check and decode to device_proof.p_proof, qualifies the other arguments with the function name and uses k for every device column. The positional signature and all authorization checks remain unchanged. The JSON field named proof in the call envelope still identifies recipient SIM evidence. At a1a1293 the hosted run reached the relation comparison, which raised P0001. Its independent readback matched the 16 baseline categories. No new hosted run is authorised.

## Relation comparison correction · offline evidence

The original projection filtered out blid_call_test by namespace. PostgreSQL stores oversized-value relations under pg_toast. On disposable PostgreSQL 17.5, the same eight table definitions and the Phase 1D LIKE source produced exactly 12 extra rows under the old projection. The reverse difference was empty. All 12 OIDs matched the following links. The hosted 17.11 failure retained only an aggregate category, so any additional hosted differences remain unknown.

| Parent | Ordinary indexes | TOAST tables | TOAST indexes |
|---|---:|---:|---:|
| org | 5 | 1 | 1 |
| authority | 1 | 1 | 1 |
| log | 1 | 1 | 1 |
| nonces | 3 | 1 | 1 |
| secret | 1 | 1 | 1 |
| invites | 1 | 0 | 0 |
| calls | 1 | 1 | 1 |
| blocks | 1 | 0 | 0 |

The [baseline](../supabase/review/blid_call_baseline.sql) snapshots every non-temporary relation by OID, including existing TOAST objects. Only absent-at-baseline, permanent, postgres-owned additions are candidates. Require the eight named RLS tables, 14 named indexes linked through pg_index, and six exclusive TOAST pairs. Check reltoastrelid and internal pg_depend links for TOAST tables, then pg_index and automatic pg_depend links for valid unique TOAST indexes. No namespace-wide exception for storage or newly created Phase 2A relations. Unexpected additions, removals and modifications report OID and before/after catalog metadata. Restoration permits zero differences. The original aggregate checks remain active. Changed DDL, copied indexes or PostgreSQL layouts may stop a future rehearsal. Investigate drift before changing the expected inventory.

[Offline regression](../supabase/review/test_call_relations.py) requires pg8000 and local PostgreSQL 17 binaries with pgcrypto. Run `python supabase/review/test_call_relations.py /path/to/pg17/bin` as an unprivileged OS user. It starts a new cluster on a private Unix socket with TCP disabled and disposes of it afterward. It exercises only catalog comparisons and synthetic table definitions. It does not run the Stage 2 bundle, access hosted data or simulate the pinned recovery fingerprint. The expected inventory, exact restoration and all 16 negative controls passed. The migration, fixture suite, checkpoint condition and transaction boundaries are unchanged. A new rehearsal requires separate approval.

## Scope and permissions

* The public SECURITY INVOKER wrapper retains its creator postgres. No CREATE grant on public, no ownership change for existing functions and no grants or revocations involving blid_v2_api_owner. Abort unless the Stage 1 membership is exactly postgres as member, supabase_admin as grantor, ADMIN true, INHERIT false and SET false. Reject an unexpected existing runtime role, schema or wrapper.
* PostgreSQL 17 creates the dedicated NOLOGIN NOINHERIT blid_call_runtime inside the transaction. The executor must have the expected ADMIN-only creator grant and no automatic SET/INHERIT. The conditional bootstrap uses a separate temporary grant made by postgres for the fresh role only. It transfers the private gateway, removes CREATE on the new schema and revokes only the temporary grant identified by grantor. The server-created ADMIN-only membership can remain for the new role. No pre-existing membership is edited. Stop on any unexpected grant or platform restriction.
* The runtime owns only the gateway. It can read the registry and authority, append audit events, read and insert challenges, invitations, call records and blocks, and update only used, claimed, spent and reported columns. Fourteen policies on seven new tables serve this role alone. The secret table has zero policies. No client has private schema usage. Runtime policies allow all rows for their specified operations, so the gateway and helpers must enforce subject isolation.
* Four private, fixed-search-path SECURITY DEFINER helpers owned by postgres bridge session/device context, device proof validation, SIM eligibility and signing. No direct grants to clients or existing schema changes. No raw keys returned. The helpers remain privileged and require review because postgres can bypass RLS. The signer accepts an internal JSON envelope. Any runtime compromise may enable signing. The wrapper never accepts such envelopes from clients. Check inherited PUBLIC privileges and platform defaults before activation.
* Three TEST listings only. No real vetting, employee credentials, phone routing or external API. No changes to existing authentication, recovery, device or SIM records during migration. The separate rehearsal uses temporary synthetic rows and rollback. Sequence increments may survive rollback. RLS on all eight new tables. No existing policy changes.

## Review of the rollback-only plan

[Complete Stage 2 SQL](../supabase/review/blid_call_stage2_rollback.sql) includes the [baseline](../supabase/review/blid_call_baseline.sql), exact migration and [fixture suite](../supabase/review/blid_call_phase2a_test.sql). It requires a single transaction and a runner that stops on error. Never run the migration body separately for Stage 2. Compare existing role attributes and memberships including grantor and options, database/schema/table/column/type/function/default ACLs, ownership, definer settings, RLS flags and policies, identity and recovery digests. Temporary namespaces and named new objects are excluded from prior-state comparisons. Check new grants and ownership independently and verify the new objects disappear on rollback to the outer savepoint. A final ROLLBACK removes the baseline itself. Final preserved-state checks run after savepoint restoration inside the transaction. A post-disconnect readback would be separate.

The pinned recovery hash must still match. If legitimate progress changes it, stop for review. Never restore an older checkpoint. Schema drift, concurrent changes or session timestamp formatting can also stop the rehearsal. After any failure ensure the transaction is rolled back. A passing assertion count by itself is insufficient. Require the RESTORED result and successful transaction rollback. No approval to perform this procedure is implied.

Run the file-only consistency checker with `python supabase/review/build_call_review.py --check`. It has no database connection.

## Complete migration including transaction boundary

SHA-256 of the [migration body](../supabase/sql/blid_call_phase2a_test.sql) is `7b64453274910e8e32ed64a2359093c0a67441b60feb738e905c5cee684f2840`. One transaction only. The outer boundary shown here is for review. A transactional migration runner supplies it.

~~~sql
begin;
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
commit;
~~~

## Separate emergency disable after activation

Abort on any unexpected result before commit. After commit, stop writers and disable entry points only under separate approval. This retains the private records, runtime role and audit trail. Verify client denial and compare the baseline. Wait for outstanding grants to expire before any reviewed reopening. No schema or role destruction is proposed.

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
