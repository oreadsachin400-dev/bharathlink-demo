-- fsdusofbpwdrdvgexxyw only. One private, finite script. Never accept caller
-- identifiers, proof values, time, phone data, or a choice of operation.
create table blid_core_v1_test.android_run (
 singleton boolean primary key default true check(singleton),
 a uuid not null references blid_core_v1_test.identities(blid),
 b uuid not null references blid_core_v1_test.identities(blid) check(a<>b),
 ha text not null, hb text not null,
 original uuid default gen_random_uuid() not null,
 spare uuid default gen_random_uuid() not null,
 replacement uuid default gen_random_uuid() not null,
 recovered uuid default gen_random_uuid() not null,
 person_fixture uuid default gen_random_uuid() not null,
 control_fixture uuid default gen_random_uuid() not null,
 phase int default 0 not null check(phase between 0 and 7),
 recovery uuid references blid_core_v1_test.recovery_requests(id),
 ready_at timestamptz, deadline timestamptz
);
alter table blid_core_v1_test.android_run enable row level security;
revoke all on blid_core_v1_test.android_run from public,anon,authenticated,service_role;

-- Resolve both approved account|BLID fingerprints. Missing accounts abort the migration.
do $seed$
declare
 ha text:='bf96932a3e0236a270480daf7547772afb6c4772f3a5ed037b00898dff72c8dd';
 hb text:='ac06b922b7c6f07b2dc24e1d13bd7d0523dbf1b2336ef94522286b0178efa4fd';
begin
 insert into blid_core_v1_test.android_run(a,b,ha,hb)
 select (select blid from blid_core_v1_test.account_links where
   encode(sha256(convert_to(account_id::text||'|'||blid::text,'UTF8')),'hex')=ha),
 (select blid from blid_core_v1_test.account_links where
   encode(sha256(convert_to(account_id::text||'|'||blid::text,'UTF8')),'hex')=hb),ha,hb;
end $seed$;

-- Privileged fixture factory. No client EXECUTE. Every approval is scoped to
-- the verified session, expires in three minutes and stays inside this script.
create function blid_core_v1_test.android_ticket(v uuid, op text, old_n uuid, new_n uuid)
returns uuid language plpgsql security invoker set search_path='' as $$
declare ticket uuid;
begin
 insert into blid_core_v1_test.mobile_approvals(blid,operation,old_token,new_token,
    account_evidence,number_control_evidence,expires_at)
 values(v,op,old_n,new_n,gen_random_uuid(),case when new_n is not null then gen_random_uuid() end,
    clock_timestamp()+interval '3 minutes') returning id into ticket;
 insert into blid_core_v1_test.mobile_approval_scope values(ticket,(auth.jwt()->>'session_id')::uuid);
 return ticket;
end $$;
revoke all on function blid_core_v1_test.android_ticket(uuid,text,uuid,uuid) from public,anon,authenticated,service_role;

create function blid_core_v1_test.android_assert(op text, ref uuid, expected text)
returns void language plpgsql security invoker set search_path='' as $$
begin
 if blid_core_v1_test.my_mobile_action(op,ref)->>'status' is distinct from expected then
   raise exception 'Mobile assertion failed: % expected %',op,expected;
 end if;
end $$;
revoke all on function blid_core_v1_test.android_assert(text,uuid,text) from public,anon,authenticated,service_role;

create function blid_core_v1_test.android_step(p_phase integer)
returns jsonb language plpgsql volatile security definer set search_path='' as $$
declare
 r blid_core_v1_test.android_run%rowtype;
 v uuid; ticket uuid; rid uuid; proof_at timestamptz;
 denied constant jsonb:='{"status":"DENIED"}';
begin
 v:=(blid_core_v1_test.read_my_profile_v2()->>'blid')::uuid;
 if v is null or p_phase is null or p_phase not between -1 and 6 then return denied; end if;
 select * into strict r from blid_core_v1_test.android_run;
 if v not in (r.a,r.b) then return denied; end if;
 if not pg_try_advisory_xact_lock(137921,12026) then return denied; end if;
 select * into strict r from blid_core_v1_test.android_run for update nowait;
 if p_phase<>-1 then
   if p_phase<>r.phase or v<>(case when r.phase in (1,3,5) then r.b else r.a end)
     then return denied; end if;
   -- Lock and revalidate the actual signed session before any fixture writes.
   perform 1 from auth.sessions where id=(auth.jwt()->>'session_id')::uuid and user_id=auth.uid()
     and (not_after is null or not_after>clock_timestamp()) for share nowait;
   if not found then return denied; end if;
   perform 1 from auth.refresh_tokens where session_id=(auth.jwt()->>'session_id')::uuid
     and revoked is false for share nowait;
   if not found or (auth.jwt()->>'exp')::numeric<=extract(epoch from clock_timestamp())
     then return denied; end if;
   if r.phase=0 then
     if exists(select 1 from blid_core_v1_test.mobile_bindings where blid in(r.a,r.b))
       or exists(select 1 from blid_core_v1_test.recovery_requests where blid in(r.a,r.b))
       or exists(select 1 from blid_core_v1_test.mobile_approvals where blid in(r.a,r.b))
       then return denied; end if;
     ticket:=blid_core_v1_test.android_ticket(v,'LINK',null,r.original);
     perform blid_core_v1_test.android_assert('LINK',ticket,'APPLIED');
     perform blid_core_v1_test.android_assert('LINK',ticket,'NOT_AVAILABLE');
     perform blid_core_v1_test.android_assert('UNLINK',
       blid_core_v1_test.android_ticket(v,'UNLINK',r.original,null),'RECOVERY_REQUIRED');
     perform blid_core_v1_test.android_assert('LINK',
       blid_core_v1_test.android_ticket(v,'LINK',null,r.spare),'APPLIED');
   elsif r.phase=1 then
     perform blid_core_v1_test.android_assert('LINK',
       blid_core_v1_test.android_ticket(v,'LINK',null,r.original),'NOT_AVAILABLE');
   elsif r.phase=2 then
     perform blid_core_v1_test.android_assert('UNLINK',
       blid_core_v1_test.android_ticket(v,'UNLINK',r.spare,null),'APPLIED');
     ticket:=blid_core_v1_test.android_ticket(v,'LINK',null,r.original);
     perform blid_core_v1_test.android_assert('CHANGE',
       blid_core_v1_test.android_ticket(v,'CHANGE',r.original,r.replacement),'APPLIED');
     -- Still in the same session, before expiry, but issued before release.
     perform blid_core_v1_test.android_assert('LINK',ticket,'NOT_AVAILABLE');
   elsif r.phase=3 then
     perform blid_core_v1_test.android_assert('LINK',
       blid_core_v1_test.android_ticket(v,'LINK',null,r.original),'APPLIED');
     perform blid_core_v1_test.android_assert('UNLINK',
       blid_core_v1_test.android_ticket(v,'UNLINK',r.replacement,null),'NOT_AVAILABLE');
   elsif r.phase=4 then
     rid:=blid_core_v1_test.begin_recovery(v,r.replacement,r.recovered);
     perform blid_core_v1_test.android_assert('COMPLETE_RECOVERY',rid,'PERSON_PROOF_REQUIRED');
     perform blid_core_v1_test.android_assert('CANCEL_RECOVERY',rid,'CANCELLED');
     perform blid_core_v1_test.android_assert('COMPLETE_RECOVERY',rid,'NOT_AVAILABLE');
     r.recovery:=blid_core_v1_test.begin_recovery(v,r.replacement,r.recovered);
     proof_at:=clock_timestamp();
     insert into blid_core_v1_test.recovery_evidence values
       (r.person_fixture,r.recovery,'INDEPENDENT_PERSON_MATCH',v,null,proof_at);
     perform blid_core_v1_test.android_assert('COMPLETE_RECOVERY',r.recovery,'SECURITY_HOLD');
     r.ready_at:=proof_at+interval '24 hours';
     select expires_at into strict r.deadline from blid_core_v1_test.recovery_requests where id=r.recovery;
   elsif r.phase=5 then
     perform blid_core_v1_test.android_assert('CANCEL_RECOVERY',r.recovery,'NOT_AVAILABLE');
     perform blid_core_v1_test.android_assert('COMPLETE_RECOVERY',r.recovery,'NOT_AVAILABLE');
   elsif r.phase=6 then
     if clock_timestamp()<r.ready_at or clock_timestamp()>=r.deadline then return denied; end if;
     perform blid_core_v1_test.android_assert('COMPLETE_RECOVERY',r.recovery,'NUMBER_PROOF_REQUIRED');
     insert into blid_core_v1_test.recovery_evidence values
       (r.control_fixture,r.recovery,'NEW_NUMBER_CONTROL',v,r.recovered,clock_timestamp());
     perform blid_core_v1_test.android_assert('COMPLETE_RECOVERY',r.recovery,'BINDING_RECOVERED');
     perform blid_core_v1_test.android_assert('COMPLETE_RECOVERY',r.recovery,'NOT_AVAILABLE');
   end if;
   r.phase:=r.phase+1;
   update blid_core_v1_test.android_run set phase=r.phase,recovery=r.recovery,
     ready_at=r.ready_at,deadline=r.deadline where singleton;
 end if;
 -- Compare both permanent mappings and exact active sets, including after resume.
 if (select count(*) from blid_core_v1_test.account_links l where l.blid in(r.a,r.b)
    and encode(sha256(convert_to(l.account_id::text||'|'||l.blid::text,'UTF8')),'hex')
        =case when l.blid=r.a then r.ha else r.hb end)<>2
    or (blid_core_v1_test.read_my_profile_v2()->>'blid')::uuid is distinct from v
    then raise exception 'BLID mismatch'; end if;
 if exists(
   with actual as (select blid,number_token from blid_core_v1_test.mobile_bindings
       where blid in(r.a,r.b) and unbound_at is null),
   wanted as (select r.a as blid,r.original as number_token where r.phase in(1,2)
       union all select r.a,r.spare where r.phase in(1,2)
       union all select r.a,r.replacement where r.phase between 3 and 6
       union all select r.b,r.original where r.phase>=4
       union all select r.a,r.recovered where r.phase=7)
   (table actual except table wanted) union all (table wanted except table actual)
 ) then raise exception 'Binding mismatch'; end if;
 if r.phase in (5,6) and not exists(select 1 from blid_core_v1_test.recovery_requests
    where id=r.recovery and blid=r.a and status='PENDING') then return denied; end if;
 return jsonb_build_object('status','SYNTHETIC_TEST_ONLY','environment','TEST',
   'phase',r.phase,'account',case when v=r.a then 'A' else 'B' end,
   'ready',r.ready_at,'deadline',r.deadline,'server_time',clock_timestamp());
end $$;
revoke all on function blid_core_v1_test.android_step(integer) from public,anon,authenticated,service_role;
grant execute on function blid_core_v1_test.android_step(integer) to authenticated;
create function public.blid_test_android_phase1b(p_phase integer)
returns jsonb language sql volatile security invoker set search_path=''
return blid_core_v1_test.android_step(p_phase);
revoke all on function public.blid_test_android_phase1b(integer) from public,anon,authenticated,service_role;
grant execute on function public.blid_test_android_phase1b(integer) to authenticated;
grant blid_v2_api_owner to postgres with set true;
grant create on schema public to blid_v2_api_owner;
alter function public.blid_test_android_phase1b(integer) owner to blid_v2_api_owner;
revoke create on schema public from blid_v2_api_owner;
revoke blid_v2_api_owner from postgres;
notify pgrst, 'reload schema';
