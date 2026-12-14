-- TEST only. Run as one transaction. All users, evidence and number tokens here
-- are newly generated fixtures. No durable accounts are used. Sequences may advance.
begin;
-- PREINSTALL
do $$
declare
  u uuid:=gen_random_uuid(); other_u uuid:=gen_random_uuid();
  s uuid:=gen_random_uuid(); s2 uuid:=gen_random_uuid(); other_s uuid:=gen_random_uuid();
  v uuid:=gen_random_uuid(); other_v uuid:=gen_random_uuid();
  n uuid:=gen_random_uuid(); n2 uuid:=gen_random_uuid(); n3 uuid:=gen_random_uuid();
  n4 uuid:=gen_random_uuid(); n5 uuid:=gen_random_uuid(); n6 uuid:=gen_random_uuid();
  ticket uuid; rid uuid; claims jsonb; step record; t timestamptz;
begin
  if has_function_privilege('anon','public.blid_test_mobile_v1(text,uuid)','execute')
    or has_function_privilege('service_role','public.blid_test_mobile_v1(text,uuid)','execute')
    or has_schema_privilege('authenticated','blid_core_v1_test','usage')
    or has_table_privilege('authenticated','blid_core_v1_test.mobile_approval_scope','insert')
    then raise exception 'unexpected grants'; end if;
  insert into auth.users(id,is_anonymous) values(u,false),(other_u,false);
  insert into auth.sessions(id,user_id) values(s,u),(s2,u),(other_s,other_u);
  insert into auth.refresh_tokens(session_id,user_id,token,revoked) values
    (s,u::text,gen_random_uuid()::text,false),(s2,u::text,gen_random_uuid()::text,false),
    (other_s,other_u::text,gen_random_uuid()::text,false);
  insert into blid_core_v1_test.identities(blid,synthetic_subject)
    values(v,gen_random_uuid()),(other_v,gen_random_uuid());
  insert into blid_core_v1_test.account_links(account_id,blid) values(u,v),(other_u,other_v);
  claims:=jsonb_build_object('role','authenticated','aud','authenticated','sub',u,
    'session_id',s,'is_anonymous',false,'exp',extract(epoch from now())+600,
    'iss','https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1');
  -- Other identity already has a number. An aged synthetic binding is used
  -- below for the recovery deadline tests without changing any system clocks.
  insert into blid_core_v1_test.mobile_bindings(blid,number_token,bound_at)
    values(other_v,n4,now()-interval '3 days');
  for step in select * from (values
    (1,'LINK',null::uuid,n,'APPLIED'),
    (2,'UNLINK',n,null,'RECOVERY_REQUIRED'),
    (3,'LINK',null,n2,'APPLIED'),
    (4,'CHANGE',n2,n3,'APPLIED'),
    (5,'UNLINK',n,null,'APPLIED'),
    (6,'LINK',null,n4,'NOT_AVAILABLE'),
    (7,'UNLINK',n4,null,'NOT_AVAILABLE'),
    (8,'LINK',null,n,'NOT_AVAILABLE'),
    (9,'LINK',null,n,'NOT_AVAILABLE'),
    (10,'LINK',null,n,'NOT_AVAILABLE')
  ) as cases(seq,op,old_n,new_n,expected) order by seq loop
    t:=clock_timestamp()+case step.seq when 8 then interval '-10 minutes'
      when 9 then interval '1 minute' when 10 then interval '-1 minute' else interval '0' end;
    insert into blid_core_v1_test.mobile_approvals(blid,operation,old_token,new_token,
      account_evidence,number_control_evidence,issued_at,expires_at)
      values(v,step.op,step.old_n,step.new_n,gen_random_uuid(),
        case when step.new_n is not null then gen_random_uuid() end,t,t+interval '4 minutes')
      returning id into ticket;
    insert into blid_core_v1_test.mobile_approval_scope values(ticket,s);
    set local role authenticated;
    perform set_config('request.jwt.claims',(claims||jsonb_build_object('sub',other_u,'session_id',other_s))::text,true);
    if public.blid_test_mobile_v1(step.op,ticket)->>'status' is distinct from 'NOT_AVAILABLE'
      then raise exception 'foreign account'; end if;
    perform set_config('request.jwt.claims',(claims||jsonb_build_object('session_id',s2))::text,true);
    if public.blid_test_mobile_v1(step.op,ticket)->>'status' is distinct from 'NOT_AVAILABLE'
      then raise exception 'wrong session'; end if;
    perform set_config('request.jwt.claims',claims::text,true);
    if public.blid_test_mobile_v1(step.op,ticket)->>'status' is distinct from step.expected
      then raise exception 'operation % failed',step.seq; end if;
    if step.expected='APPLIED' and public.blid_test_mobile_v1(step.op,ticket)->>'status' is distinct from 'NOT_AVAILABLE'
      then raise exception 'replayed approval'; end if;
    reset role;
  end loop;
  if (select count(*) from blid_core_v1_test.mobile_event_outbox where blid=v)<>4
    then raise exception 'outbox mismatch'; end if;
  insert into blid_core_v1_test.mobile_approvals(blid,operation,new_token,
    account_evidence,number_control_evidence,expires_at)
    values(v,'LINK',n,gen_random_uuid(),gen_random_uuid(),clock_timestamp()+interval '3 minutes')
    returning id into ticket;
  insert into blid_core_v1_test.mobile_approval_scope values(ticket,s);
  rid:=blid_core_v1_test.begin_recovery(v,n3,n5);
  if rid is null then raise exception 'begin'; end if;
  set local role authenticated;
  perform set_config('request.jwt.claims',(claims||jsonb_build_object('sub',other_u,'session_id',other_s))::text,true);
  if public.blid_test_mobile_v1('CANCEL_RECOVERY',rid)->>'status' is distinct from 'NOT_AVAILABLE'
    then raise exception 'foreign cancellation'; end if;
  perform set_config('request.jwt.claims',claims::text,true);
  if public.blid_test_mobile_v1('LINK',ticket)->>'status' is distinct from 'NOT_AVAILABLE'
    then raise exception 'pending recovery'; end if;
  if public.blid_test_mobile_v1('COMPLETE_RECOVERY',rid)->>'status' is distinct from 'PERSON_PROOF_REQUIRED'
    then raise exception 'missing proof'; end if;
  reset role;
  insert into blid_core_v1_test.recovery_evidence values
    (gen_random_uuid(),rid,'INDEPENDENT_PERSON_MATCH',v,null,clock_timestamp());
  set local role authenticated;
  if public.blid_test_mobile_v1('COMPLETE_RECOVERY',rid)->>'status' is distinct from 'SECURITY_HOLD'
    then raise exception 'hold'; end if;
  if public.blid_test_mobile_v1('CANCEL_RECOVERY',rid)->>'status' is distinct from 'CANCELLED'
    then raise exception 'cancel'; end if;
  if public.blid_test_mobile_v1('LINK',ticket)->>'status' is distinct from 'NOT_AVAILABLE'
    then raise exception 'pre-recovery approval reused'; end if;
  reset role;
  t:=now()-interval '26 hours';
  insert into blid_core_v1_test.recovery_requests(blid,old_token,new_token,requested_at,expires_at)
    values(other_v,n4,n6,t,t+interval '72 hours') returning id into rid;
  insert into blid_core_v1_test.recovery_evidence values
    (gen_random_uuid(),rid,'INDEPENDENT_PERSON_MATCH',other_v,null,t+interval '1 hour');
  set local role authenticated;
  perform set_config('request.jwt.claims',(claims||jsonb_build_object('sub',other_u,'session_id',other_s))::text,true);
  if public.blid_test_mobile_v1('COMPLETE_RECOVERY',rid)->>'status' is distinct from 'NUMBER_PROOF_REQUIRED'
    then raise exception 'missing number proof'; end if;
  reset role;
  insert into blid_core_v1_test.recovery_evidence values
    (gen_random_uuid(),rid,'NEW_NUMBER_CONTROL',other_v,n6,clock_timestamp());
  set local role authenticated;
  if public.blid_test_mobile_v1('COMPLETE_RECOVERY',rid)->>'status' is distinct from 'BINDING_RECOVERED'
    then raise exception 'recover'; end if;
  if public.blid_test_mobile_v1('COMPLETE_RECOVERY',rid)->>'status' is distinct from 'NOT_AVAILABLE'
    then raise exception 'replay'; end if;
  if public.blid_test_mobile_v1('STATUS',null)->>'active_count' is distinct from '1'
    then raise exception 'status'; end if;
  reset role;
  if not exists(select 1 from blid_core_v1_test.mobile_bindings where blid=other_v and number_token=n6 and unbound_at is null)
    or not exists(select 1 from blid_core_v1_test.account_links where blid=other_v and account_id=other_u)
    then raise exception 'identity changed'; end if;
end $$;
select 'PASS' as mobile_gateway;
rollback;
