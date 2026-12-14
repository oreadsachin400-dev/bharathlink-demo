-- Only fsdusofbpwdrdvgexxyw. Atomic TEST migration. No production issuer.
create schema blid_sim_test;
revoke all on schema blid_sim_test from public,anon,authenticated,service_role;
alter default privileges in schema blid_sim_test revoke execute on functions from public;
create table blid_sim_test.channels(
 device uuid primary key references blid_core_v1_test.identity_devices(device_token),
 kind text not null check(kind in ('SIMULATED_NATIVE','WEB'))
);
-- One random credential per synthetic subscription incarnation. Never a telecom ID.
create table blid_sim_test.bindings(
 id uuid primary key default gen_random_uuid(),
 owner_id uuid not null references blid_core_v1_test.identities(blid),
 mobile uuid not null references blid_core_v1_test.mobile_bindings(id),
 device uuid not null references blid_sim_test.channels(device),
 slot int not null check(slot in (1,2)),
 form text not null check(form in ('PHYSICAL','ESIM')),
 credential uuid not null unique,
 created timestamptz not null default clock_timestamp(),
 seq bigint not null default 0,
 state text not null default 'UNKNOWN' check(state in ('VERIFIED','UNVERIFIED','UNKNOWN','EXPIRED','REVOKED')),
 observed timestamptz, until_at timestamptz, activated timestamptz, native_session uuid,
 check(state<>'VERIFIED' or (observed is not null and until_at is not null
   and until_at>observed and until_at<=observed+interval '2 minutes'))
);
create unique index one_live_sim on blid_sim_test.bindings(mobile) where state<>'REVOKED';
create unique index one_live_slot on blid_sim_test.bindings(device,slot) where state<>'REVOKED';
create table blid_sim_test.events(
 event_id uuid primary key default gen_random_uuid(), owner_id uuid not null,
 binding uuid, kind text not null, happened timestamptz not null default clock_timestamp(),
 origin text not null default 'SYNTHETIC_TEST_ONLY' check(origin='SYNTHETIC_TEST_ONLY')
);
create table blid_sim_test.outbox(
 event_id uuid primary key references blid_sim_test.events, queued timestamptz not null default clock_timestamp()
);
create table blid_sim_test.nonces(
 id uuid primary key default gen_random_uuid(), subject uuid not null, owner_id uuid not null,
 sid uuid not null, device uuid not null, op text not null, ref uuid, digest bytea not null,
 issued timestamptz not null default clock_timestamp(), used timestamptz
);
create index sim_nonce_device on blid_sim_test.nonces(device,issued);
create table blid_sim_test.links(
 id uuid primary key default gen_random_uuid(), owner_id uuid not null, subject uuid not null,
 web_device uuid not null, web_session uuid not null, qr_hash bytea unique not null,
 issued timestamptz not null default clock_timestamp(), consumed timestamptz,
 binding uuid references blid_sim_test.bindings, native_session uuid,
 expires timestamptz, revoked timestamptz,
 check(consumed is null or (expires is not null and expires<=consumed+interval '6 hours'
   and binding is not null and native_session is not null))
);
create unique index sim_single_web on blid_sim_test.links(web_session) where revoked is null;
do $$
declare n text;
begin
 foreach n in array array['channels','bindings','events','outbox','nonces','links'] loop
   execute format('alter table blid_sim_test.%I enable row level security',n);
 end loop;
end $$;
revoke all on all tables in schema blid_sim_test from public,anon,authenticated,service_role;

create function blid_sim_test.emit(v uuid,b uuid,k text,e uuid default gen_random_uuid())
returns void language plpgsql set search_path='' as $$
begin
 insert into blid_sim_test.events(event_id,owner_id,binding,kind) values(e,v,b,k);
 insert into blid_sim_test.outbox(event_id) values(e);
end $$;

create function blid_sim_test.allowed(v uuid,d uuid)
returns boolean language sql volatile set search_path='' as $$
 select blid_core_v1_test.device_is_active(v,d)
   and not exists(select 1 from blid_core_v1_test.recovery_requests
       where blid=v and status='PENDING' and expires_at>clock_timestamp())
$$;
-- Privileged provisioning only. A mobile row is an ownership epoch, not a phone number.
create function blid_sim_test.stage(v uuid,m uuid,d uuid,s int,f text,k uuid)
returns uuid language plpgsql set search_path='' as $$
declare b uuid;
begin
 if m is null or not pg_try_advisory_xact_lock(hashtextextended('sim:'||m::text,0))
   then raise exception 'SIM_BUSY' using errcode='55P03'; end if;
 if not pg_try_advisory_xact_lock(137921,12026) then raise exception 'SIM_BUSY' using errcode='55P03'; end if;
 -- Lost subscriptions require a new ownership epoch from trusted recovery.
 if exists(select 1 from blid_sim_test.events ev join blid_sim_test.bindings r on r.id=ev.binding
   where r.mobile=m and ev.kind='LOST_REVOKED') then return null; end if;
 if not blid_sim_test.allowed(v,d) or not exists(select 1 from blid_sim_test.channels
   where device=d and kind='SIMULATED_NATIVE') or not exists(
   select 1 from blid_core_v1_test.mobile_bindings where id=m and blid=v and unbound_at is null)
   then return null; end if;
 insert into blid_sim_test.bindings(owner_id,mobile,device,slot,form,credential)
   values(v,m,d,s,f,k) on conflict do nothing returning id into b;
 if b is not null then perform blid_sim_test.emit(v,b,'STAGED'); end if;
 return b;
end $$;

-- Private synthetic issuer only. There is NO client route to record evidence.
-- Adverse events work even during recovery and without an active user session.
create function blid_sim_test.observe(b uuid,k uuid,e uuid,n bigint,signal text,at_time timestamptz)
returns text language plpgsql set search_path='' as $$
declare r blid_sim_test.bindings%rowtype; t timestamptz; next_state text; keep boolean;
begin
 if not pg_try_advisory_xact_lock(137921,12026) then return 'BUSY'; end if;
 select * into r from blid_sim_test.bindings where id=b and credential=k for update nowait;
 if not found or r.state='REVOKED' or n is null or n<=r.seq or e is null
    or exists(select 1 from blid_sim_test.events where event_id=e) then return 'DENIED'; end if;
 t:=clock_timestamp();
 if signal is null or signal not in ('PRESENT','ESIM_ACTIVE','ROAMING_PRESENT','REMOVED',
   'DEACTIVATED','LOST','SWAPPED','REPLACED','MOVED','MIGRATED_OUT','PORT','UNKNOWN','REVOKED')
    then signal:='UNKNOWN'; end if;
 next_state:=case
   when signal in ('DEACTIVATED','LOST','SWAPPED','REPLACED','MOVED','MIGRATED_OUT','REVOKED') then 'REVOKED'
   when signal in ('REMOVED','PORT') then 'UNVERIFIED'
   when signal='UNKNOWN' or at_time is null or at_time>t or at_time<r.created
     or at_time<=r.observed or n<>r.seq+1 then 'UNKNOWN'
   when at_time+interval '2 minutes'<=t then 'EXPIRED'
   when signal='ESIM_ACTIVE' and r.form<>'ESIM' then 'UNVERIFIED'
   when not blid_sim_test.allowed(r.owner_id,r.device) or not exists(
     select 1 from blid_core_v1_test.mobile_bindings where id=r.mobile and blid=r.owner_id and unbound_at is null)
     then 'UNVERIFIED'
   else 'VERIFIED' end;
 keep:=coalesce(next_state='VERIFIED' and r.state='VERIFIED' and r.until_at>t and r.activated is not null and exists(select 1 from blid_core_v1_test.account_links l
    where l.blid=r.owner_id and blid_core_v1_test.device_session_live(l.account_id,r.native_session)),false);
 update blid_sim_test.bindings set seq=n,state=next_state,
   observed=greatest(observed,least(coalesce(at_time,t),t)),
   until_at=case when next_state='VERIFIED' then at_time+interval '2 minutes' end,
   activated=case when keep then activated end,native_session=case when keep then native_session end
   where id=b;
 if not keep then
   update blid_sim_test.links set revoked=t where binding=b and revoked is null;
 end if;
 perform blid_sim_test.emit(r.owner_id,b,signal||'_'||next_state,e);
 return next_state;
end $$;

-- Compute effective state at decision time. No cached proof survives a recovery,
-- device retirement, mobile reassignment, evidence lapse or auth session loss.
create function blid_sim_test.effective(b uuid,v uuid,d uuid)
returns text language plpgsql volatile set search_path='' as $$
declare r blid_sim_test.bindings%rowtype;
begin
 select * into r from blid_sim_test.bindings where id=b and owner_id=v and device=d;
 if not found then return 'UNKNOWN'; end if;
 if r.state='REVOKED' or not blid_core_v1_test.device_is_active(v,d) or not exists(
   select 1 from blid_core_v1_test.mobile_bindings where id=r.mobile and blid=v and unbound_at is null)
    then return 'REVOKED'; end if;
 if r.state<>'VERIFIED' then return r.state; end if;
 if r.until_at is null or r.until_at<=clock_timestamp() then return 'EXPIRED'; end if;
 if exists(select 1 from blid_core_v1_test.recovery_requests where blid=v
   and coalesce(finished_at,expires_at)>=least(r.observed,coalesce(r.activated,r.observed)))
    then return 'UNVERIFIED'; end if;
 return 'VERIFIED';
end $$;

-- Private dispatcher: called only after a signed, session-scoped one-use challenge.
create function blid_sim_test.act(u uuid,v uuid,s uuid,d uuid,op text,b uuid,code text)
returns jsonb language plpgsql set search_path='' as $$
declare
 no constant jsonb:='{"status":"DENIED"}';
 r blid_sim_test.bindings%rowtype; l blid_sim_test.links%rowtype;
 t timestamptz:=clock_timestamp(); mode text; state_now text; secret text;
begin
 if not blid_sim_test.allowed(v,d) or not blid_core_v1_test.device_session_live(u,s)
   or not exists(select 1 from blid_core_v1_test.account_links where account_id=u and blid=v)
    then return no; end if;
 select kind into mode from blid_sim_test.channels where device=d;
 if op='STATUS' then
   return jsonb_build_object('status','SYNTHETIC_TEST_ONLY','channel',coalesce(mode,'UNASSIGNED'),
     'bindings',coalesce((select jsonb_agg(jsonb_build_object('id',id,'slot',slot,'form',form,
       'state',blid_sim_test.effective(id,v,d)) order by slot)
      from blid_sim_test.bindings where owner_id=v and device=d),'[]'::jsonb));
 end if;
 if mode='WEB' then
   if op='PAIR' then
     secret:=encode(extensions.gen_random_bytes(32),'hex');
     update blid_sim_test.links set revoked=t where web_session=s and revoked is null;
     insert into blid_sim_test.links(owner_id,subject,web_device,web_session,qr_hash)
       values(v,u,d,s,sha256(convert_to(secret,'UTF8'))) returning id into b;
     perform blid_sim_test.emit(v,null,'QR_CREATED');
     return jsonb_build_object('status','SCAN_REQUIRED','qr',secret,'id',b);
   end if;
   select * into l from blid_sim_test.links where id=b and web_session=s and subject=u
     and owner_id=v and web_device=d and revoked is null for update;
   if not found then return no; end if;
   if op='LOGOUT' then
     update blid_sim_test.links set revoked=t where id=l.id;
     perform blid_sim_test.emit(v,l.binding,'WEB_LOGOUT');
     return '{"status":"REVOKED"}';
   end if;
   if op='USE' and l.consumed is not null and l.expires>t and l.consumed+interval '6 hours'>t then
     select * into r from blid_sim_test.bindings where id=l.binding and owner_id=v;
     if found and r.native_session=l.native_session and r.activated<=l.consumed
       and blid_sim_test.effective(r.id,v,r.device)='VERIFIED'
       and blid_core_v1_test.device_session_live(u,l.native_session)
       then return '{"status":"SIMULATED_ACCESS"}'; end if;
   end if;
   return no;
 end if;
 if mode is distinct from 'SIMULATED_NATIVE' then return no; end if;
 select * into r from blid_sim_test.bindings where id=b and owner_id=v and device=d for update;
 if not found then return no; end if;
 state_now:=blid_sim_test.effective(b,v,d);
 if op='REVOKE' and r.state<>'REVOKED' then
   return jsonb_build_object('status',blid_sim_test.observe(b,r.credential,gen_random_uuid(),r.seq+1,'REVOKED',t));
 end if;
 if op='LOGOUT' and r.native_session=s then
   update blid_sim_test.bindings set activated=null,native_session=null,state='UNVERIFIED' where id=b;
   update blid_sim_test.links set revoked=t where binding=b and revoked is null;
   perform blid_sim_test.emit(v,b,'NATIVE_LOGOUT');
   return '{"status":"REVOKED"}';
 end if;
 if state_now<>'VERIFIED' then return no; end if;
 if op='BIND' and r.activated is null and exists(select 1 from auth.sessions
     where id=s and user_id=u and created_at<=r.observed) then
   update blid_sim_test.bindings set activated=t,native_session=s where id=b;
   perform blid_sim_test.emit(v,b,'BOUND');
   return '{"status":"BOUND"}';
 end if;
 if r.native_session is distinct from s or r.activated is null then return no; end if;
 if op='USE' then return '{"status":"SIMULATED_ACCESS"}'; end if;
 if op='RELINK' and code ~ '^[0-9a-f]{64}$' then
   select * into l from blid_sim_test.links where qr_hash=sha256(convert_to(code,'UTF8'))
     and owner_id=v and subject=u and web_device<>d and web_session<>s
     and issued<=t and issued+interval '90 seconds'>t and consumed is null and revoked is null for update;
   if not found or not blid_core_v1_test.device_is_active(v,l.web_device)
     or not blid_core_v1_test.device_session_live(u,l.web_session)
     or exists(select 1 from blid_core_v1_test.recovery_requests where blid=v
       and coalesce(finished_at,expires_at)>=l.issued) then return no; end if;
   update blid_sim_test.links set binding=b,native_session=s,consumed=t,expires=t+interval '6 hours' where id=l.id;
   perform blid_sim_test.emit(v,b,'WEB_LINKED');
   return '{"status":"LINKED"}';
 end if;
 return no;
end $$;

-- Domain separation from Phase 1C. No client parameter selects evidence or channel.
create function blid_sim_test.gateway(p_device uuid,p_op text,p_ref uuid,p_code text,p_nonce uuid,p_mac text)
returns jsonb language plpgsql volatile security definer set search_path='' as $$
declare
 no constant jsonb:='{"status":"DENIED","origin":"SYNTHETIC_TEST_ONLY"}';
 u uuid; s uuid; v uuid; key_bytes bytea; h bytea; msg text; challenge uuid; result jsonb;
begin
 if p_op is null or p_op not in ('STATUS','PAIR','BIND','USE','RELINK','LOGOUT','REVOKE')
   or (p_op in ('STATUS','PAIR'))<>(p_ref is null)
   or (p_op='RELINK')<>(p_code is not null)
   or (p_code is not null and p_code !~ '^[a-f0-9]{64}$')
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
   if (select count(*) from blid_sim_test.nonces where device=p_device
     and issued>clock_timestamp()-interval '1 minute')>=60 then return no; end if;
   insert into blid_sim_test.nonces(subject,owner_id,sid,device,op,ref,digest)
     values(u,v,s,p_device,p_op,p_ref,h) returning id into challenge;
 else
   update blid_sim_test.nonces set used=clock_timestamp()
    where id=p_nonce and subject=u and owner_id=v and sid=s and device=p_device
      and op=p_op and ref is not distinct from p_ref and digest=h and used is null
      and issued<=clock_timestamp() and issued+interval '60 seconds'>clock_timestamp()
    returning id into challenge;
   if not found then return no; end if;
 end if;
 msg:=concat_ws('|','BLID1D','fsdusofbpwdrdvgexxyw',v,u,s,p_device,p_op,
     coalesce(p_ref::text,'-'),encode(h,'hex'),challenge);
 if p_nonce is null then return jsonb_build_object('status','CHALLENGE','nonce',challenge,
   'message',msg,'origin','SYNTHETIC_TEST_ONLY'); end if;
 if p_mac !~ '^[a-f0-9]{64}$' or sha256(extensions.hmac(convert_to(msg,'UTF8'),key_bytes,'sha256'))
    <>sha256(decode(p_mac,'hex')) then return no; end if;
 result:=blid_sim_test.act(u,v,s,p_device,p_op,p_ref,p_code);
 if result->>'status'='DENIED' then perform blid_sim_test.emit(v,null,'DENIED_'||p_op); end if;
 return result||jsonb_build_object('origin','SYNTHETIC_TEST_ONLY','telecom_verified',false,'identity_verified',false);
exception when lock_not_available or invalid_text_representation then return no;
end $$;
revoke all on all functions in schema blid_sim_test from public,anon,authenticated,service_role;
grant execute on function blid_sim_test.gateway(uuid,text,uuid,text,uuid,text) to authenticated;
create function public.blid_test_sim_v1(p_device uuid,p_op text,p_ref uuid,p_code text,p_nonce uuid,p_mac text)
returns jsonb language sql volatile security invoker set search_path=''
return blid_sim_test.gateway(p_device,p_op,p_ref,p_code,p_nonce,p_mac);
revoke all on function public.blid_test_sim_v1(uuid,text,uuid,text,uuid,text) from public,anon,authenticated,service_role;
grant execute on function public.blid_test_sim_v1(uuid,text,uuid,text,uuid,text) to authenticated;
grant blid_v2_api_owner to postgres with set true;
grant create on schema public to blid_v2_api_owner;
alter function public.blid_test_sim_v1(uuid,text,uuid,text,uuid,text) owner to blid_v2_api_owner;
revoke create on schema public from blid_v2_api_owner;
revoke blid_v2_api_owner from postgres;
notify pgrst, 'reload schema';
