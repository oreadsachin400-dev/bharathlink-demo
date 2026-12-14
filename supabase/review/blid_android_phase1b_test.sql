-- Pre-install only. Inline the complete migration at the marker in a single transaction.
-- Only the new, uncommitted run is redirected to throwaway fixtures. No clocks changed.
begin;
-- MIGRATION
do $$
declare
 u uuid:=gen_random_uuid(); w uuid:=gen_random_uuid();
 s uuid:=gen_random_uuid(); t uuid:=gen_random_uuid();
 x uuid:=gen_random_uuid(); y uuid:=gen_random_uuid();
 claims jsonb; i int; data jsonb;
begin
 if has_function_privilege('anon','public.blid_test_android_phase1b(integer)','execute')
    or has_function_privilege('authenticated','blid_core_v1_test.android_ticket(uuid,text,uuid,uuid)','execute')
    or has_table_privilege('authenticated','blid_core_v1_test.android_run','select')
    then raise exception 'fixture exposure'; end if;
 insert into auth.users(id,is_anonymous) values(u,false),(w,false);
 insert into auth.sessions(id,user_id) values(s,u),(t,w);
 insert into auth.refresh_tokens(session_id,user_id,token,revoked) values
   (s,u::text,gen_random_uuid()::text,false),(t,w::text,gen_random_uuid()::text,false);
 insert into blid_core_v1_test.identities(blid,synthetic_subject)
    values(x,gen_random_uuid()),(y,gen_random_uuid());
 insert into blid_core_v1_test.account_links(account_id,blid) values(u,x),(w,y);
 claims:=jsonb_build_object('role','authenticated','aud','authenticated','is_anonymous',false,
   'iss','https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1','exp',extract(epoch from now())+300);
 perform set_config('request.jwt.claims',(claims||jsonb_build_object('sub',u,'session_id',s))::text,true);
 set local role authenticated;
 if public.blid_test_android_phase1b(0)->>'status' is distinct from 'DENIED' then raise exception 'unlisted user'; end if;
 reset role;
 update blid_core_v1_test.android_run set a=x,b=y,
   ha=encode(sha256(convert_to(u::text||'|'||x::text,'UTF8')),'hex'),
   hb=encode(sha256(convert_to(w::text||'|'||y::text,'UTF8')),'hex') where singleton;
 set local role authenticated;
 for i in 0..5 loop
   perform set_config('request.jwt.claims',(claims||case when i in(1,3,5)
     then jsonb_build_object('sub',w,'session_id',t) else jsonb_build_object('sub',u,'session_id',s) end)::text,true);
   if public.blid_test_android_phase1b(-1)->>'phase' is distinct from i::text then raise exception 'resume %',i; end if;
   data:=public.blid_test_android_phase1b(i);
   if data->>'phase' is distinct from (i+1)::text then raise exception 'step % failed',i; end if;
   if public.blid_test_android_phase1b(i)->>'status' is distinct from 'DENIED' then raise exception 'replay'; end if;
   if public.blid_test_android_phase1b(i+1)->>'status' is distinct from 'DENIED' then raise exception 'wrong subject'; end if;
 end loop;
 perform set_config('request.jwt.claims',(claims||jsonb_build_object('sub',u,'session_id',s))::text,true);
 if public.blid_test_android_phase1b(6)->>'status' is distinct from 'DENIED'
   or public.blid_test_android_phase1b(-1)->>'phase' is distinct from '6' then raise exception 'hold'; end if;
 reset role;
 if exists(select 1 from blid_core_v1_test.recovery_evidence where blid=x and kind='NEW_NUMBER_CONTROL')
 then raise exception 'premature evidence'; end if;
end $$;
select 'PASS through hold only' as rehearsal;
rollback;
