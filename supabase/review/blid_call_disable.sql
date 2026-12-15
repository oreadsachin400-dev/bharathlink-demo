-- REVIEW ONLY. Emergency disable AFTER activation, exclusively on fsdusofbpwdrdvgexxyw.
-- No data removal. No changes to prior gateways, RLS policies or identity records.
begin;
revoke execute on function public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)
 from public,anon,authenticated,service_role;
revoke execute on function blid_call_test.gateway(uuid,text,uuid,text,uuid,text)
 from public,anon,authenticated,service_role;
notify pgrst, 'reload schema';
commit;
