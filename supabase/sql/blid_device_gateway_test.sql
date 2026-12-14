-- fsdusofbpwdrdvgexxyw only, atomic migration. No changes to existing policies.
create table blid_core_v1_test.device_keys (
 id uuid primary key default gen_random_uuid(),
 blid uuid not null references blid_core_v1_test.identities(blid),
 account_id uuid not null,
 secret bytea not null check(octet_length(secret)=32),
 created_at timestamptz not null default clock_timestamp(),
 proof uuid unique,
 proof_session uuid,
 proved_at timestamptz
);
create index device_keys_owner on blid_core_v1_test.device_keys(blid,created_at);
create table blid_core_v1_test.device_challenges (
 nonce uuid primary key default gen_random_uuid(),
 actor uuid not null references blid_core_v1_test.device_keys(id),
 sid uuid not null,
 op text not null check(op in ('REQUEST','LIST','LINK','REVOKE')),
 target uuid,
 issued timestamptz not null default clock_timestamp(),
 used timestamptz,
 check((target is null)=(op in ('REQUEST','LIST')))
);
create index device_challenges_actor on blid_core_v1_test.device_challenges(actor,issued);
alter table blid_core_v1_test.device_keys enable row level security;
alter table blid_core_v1_test.device_challenges enable row level security;
revoke all on blid_core_v1_test.device_keys,blid_core_v1_test.device_challenges
 from public,anon,authenticated,service_role;

-- Serialize decisions with the existing private device and recovery routines.
create function blid_core_v1_test.device_session_live(u uuid,s uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
begin
 perform 1 from auth.sessions a join auth.users b on b.id=a.user_id
 where a.id=s and a.user_id=u and a.oauth_client_id is null
   and (a.not_after is null or a.not_after>clock_timestamp())
   and b.is_anonymous is false and b.email_confirmed_at is not null and b.deleted_at is null
   and (b.banned_until is null or b.banned_until<=clock_timestamp()) for share of a nowait;
 if not found then return false; end if;
 perform 1 from auth.refresh_tokens where session_id=s and revoked is false for share nowait;
 return found;
end $$;
revoke all on function blid_core_v1_test.device_session_live(uuid,uuid)
 from public,anon,authenticated,service_role;

-- Operator calls this directly ONLY for BOOTSTRAP after checking the full
-- fingerprint independently. LINK and REVOKE arrive via the signed gateway.
create function blid_core_v1_test.device_decide(v uuid,op text,who uuid,dest uuid,actor_session uuid)
returns text language plpgsql security invoker set search_path='' as $$
declare k blid_core_v1_test.device_keys%rowtype; approval uuid; outcome text;
begin
 if not pg_try_advisory_xact_lock(137921,12026) then return 'DENIED'; end if;
 if op is null or op not in ('BOOTSTRAP','LINK','REVOKE')
    or exists(select 1 from blid_core_v1_test.recovery_requests where blid=v and status='PENDING'
              and expires_at>clock_timestamp()) then return 'DENIED'; end if;
 select * into k from blid_core_v1_test.device_keys where id=dest and blid=v for update nowait;
 if not found or not exists(select 1 from blid_core_v1_test.account_links
     where blid=v and account_id=k.account_id) then return 'DENIED'; end if;
 if op='BOOTSTRAP' then
   if who is not null or actor_session is not null or exists(
     select 1 from blid_core_v1_test.identity_devices where blid=v) then return 'DENIED'; end if;
 elsif who is null or who=dest or not blid_core_v1_test.device_is_active(v,who)
   or not blid_core_v1_test.device_session_live(k.account_id,actor_session) then return 'DENIED';
 end if;
 if op<>'REVOKE' then
   if k.proof is null or k.proved_at is null or k.proved_at>clock_timestamp()
      or k.proved_at+interval '5 minutes'<=clock_timestamp()
      or k.proof_session=actor_session
      or not blid_core_v1_test.device_session_live(k.account_id,k.proof_session)
      or exists(select 1 from blid_core_v1_test.identity_devices where device_token=dest)
      or exists(select 1 from blid_core_v1_test.recovery_requests
                where blid=v and coalesce(finished_at,expires_at)>=k.proved_at)
      then return 'DENIED'; end if;
 elsif not blid_core_v1_test.device_is_active(v,dest) then return 'DENIED';
 end if;
 insert into blid_core_v1_test.device_approvals(blid,device_token,operation,approver_token,
   account_evidence,possession_evidence,expires_at)
 values(v,dest,op,who,gen_random_uuid(),case when op<>'REVOKE' then k.proof end,
   clock_timestamp()+interval '1 minute') returning id into approval;
 outcome:=blid_core_v1_test.apply_device_approval(approval);
 if outcome not in ('DEVICE_REGISTERED','DEVICE_REVOKED') then raise exception 'Device decision refused'; end if;
 return outcome;
end $$;
revoke all on function blid_core_v1_test.device_decide(uuid,text,uuid,uuid,uuid)
 from public,anon,authenticated,service_role;

create function blid_core_v1_test.device_gateway(p_cmd text,p_actor uuid,p_op text,p_target uuid,p_nonce uuid,p_mac text)
returns jsonb language plpgsql volatile security definer set search_path='' as $$
declare
 denied constant jsonb:='{"status":"DENIED"}';
 v uuid; u uuid; s uuid; active boolean; msg text; result text; expected bytea;
 k blid_core_v1_test.device_keys%rowtype;
 c blid_core_v1_test.device_challenges%rowtype;
begin
 v:=(blid_core_v1_test.read_my_profile_v2()->>'blid')::uuid;
 if v is null or not pg_try_advisory_xact_lock(137921,12026) then return denied; end if;
 u:=auth.uid(); s:=(auth.jwt()->>'session_id')::uuid;
 if not blid_core_v1_test.device_session_live(u,s)
    or (auth.jwt()->>'exp')::numeric<=extract(epoch from clock_timestamp())
    or exists(select 1 from blid_core_v1_test.recovery_requests where blid=v
       and status='PENDING' and expires_at>clock_timestamp()) then return denied; end if;
 if p_cmd='ENROLL' then
   if num_nonnulls(p_actor,p_op,p_target,p_nonce,p_mac)<>0 or
     (select count(*) from blid_core_v1_test.device_keys where blid=v
      and created_at>clock_timestamp()-interval '1 hour')>=6 then return denied; end if;
   insert into blid_core_v1_test.device_keys(blid,account_id,secret)
    values(v,u,extensions.gen_random_bytes(32)) returning * into k;
   -- Only delivery of the new symmetric key. No subsequent export operation.
   return jsonb_build_object('status','CANDIDATE','id',k.id,'material',encode(k.secret,'hex'));
 end if;
 select * into k from blid_core_v1_test.device_keys where id=p_actor and account_id=u and blid=v;
 if not found or p_op is null or p_op not in ('REQUEST','LIST','LINK','REVOKE')
   or ((p_target is null)<>(p_op in ('REQUEST','LIST'))) or p_target=p_actor then return denied; end if;
 active:=blid_core_v1_test.device_is_active(v,p_actor);
 if p_op='REQUEST' then
   if exists(select 1 from blid_core_v1_test.identity_devices where device_token=p_actor)
      then return denied; end if;
 elsif not active then return denied; end if;
 if p_cmd='CHALLENGE' then
   if p_nonce is not null or p_mac is not null or
      (select count(*) from blid_core_v1_test.device_challenges where actor=p_actor
        and issued>clock_timestamp()-interval '1 minute')>=30 then return denied; end if;
   insert into blid_core_v1_test.device_challenges(actor,sid,op,target)
    values(p_actor,s,p_op,p_target) returning * into c;
 elsif p_cmd='PROVE' then
   select * into c from blid_core_v1_test.device_challenges
     where nonce=p_nonce and actor=p_actor and sid=s and op=p_op and target is not distinct from p_target
       and used is null and issued<=clock_timestamp() and issued+interval '60 seconds'>clock_timestamp()
     for update nowait;
   if not found then return denied; end if;
   update blid_core_v1_test.device_challenges set used=clock_timestamp() where nonce=c.nonce;
 else return denied; end if;
 msg:=concat_ws('|','BLID1C','fsdusofbpwdrdvgexxyw',v,u,s,k.id,p_op,coalesce(p_target::text,'-'),c.nonce);
 if p_cmd='CHALLENGE' then
   return jsonb_build_object('status','CHALLENGE','nonce',c.nonce,'message',msg);
 end if;
 if p_mac is null or p_mac !~ '^[0-9a-f]{64}$' then return denied; end if;
 expected:=extensions.hmac(convert_to(msg,'UTF8'),k.secret,'sha256');
 if sha256(expected)<>sha256(decode(p_mac,'hex')) then return denied; end if;
 if p_op='REQUEST' then
   update blid_core_v1_test.device_keys set proof=c.nonce,proof_session=s,proved_at=clock_timestamp()
    where id=k.id;
   return jsonb_build_object('status','PENDING','first',not exists(
       select 1 from blid_core_v1_test.identity_devices where blid=v));
 elsif p_op='LIST' then
   return jsonb_build_object('status','ACTIVE','devices',(select jsonb_agg(
     jsonb_build_object('id',device_token,'registered',registered_at,'revoked',revoked_at)
     order by registered_at) from blid_core_v1_test.identity_devices where blid=v));
 end if;
 result:=blid_core_v1_test.device_decide(v,p_op,p_actor,p_target,s);
 return jsonb_build_object('status',result);
exception when lock_not_available or invalid_text_representation then return denied;
end $$;
revoke all on function blid_core_v1_test.device_gateway(text,uuid,text,uuid,uuid,text)
 from public,anon,authenticated,service_role;
grant execute on function blid_core_v1_test.device_gateway(text,uuid,text,uuid,uuid,text) to authenticated;
create function public.blid_test_devices_v1(p_cmd text,p_actor uuid,p_op text,p_target uuid,p_nonce uuid,p_mac text)
returns jsonb language sql volatile security invoker set search_path=''
return blid_core_v1_test.device_gateway(p_cmd,p_actor,p_op,p_target,p_nonce,p_mac);
revoke all on function public.blid_test_devices_v1(text,uuid,text,uuid,uuid,text)
 from public,anon,authenticated,service_role;
grant execute on function public.blid_test_devices_v1(text,uuid,text,uuid,uuid,text) to authenticated;
grant blid_v2_api_owner to postgres with set true;
grant create on schema public to blid_v2_api_owner;
alter function public.blid_test_devices_v1(text,uuid,text,uuid,uuid,text) owner to blid_v2_api_owner;
revoke create on schema public from blid_v2_api_owner;
revoke blid_v2_api_owner from postgres;
notify pgrst, 'reload schema';
