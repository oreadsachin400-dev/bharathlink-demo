-- Same request as A. Timing failures must not be counted as contention.
begin;
do $$
begin
 perform blid_sim_test.stage('e9b7fe7a-c5ec-4b1e-a0b4-99c325de24ce','036f246a-9334-4165-971e-3be7705380bf','b9f7eb3b-eb49-445a-a100-92cdd30782b3',1,'PHYSICAL','78ff8fe5-8702-4875-8c0e-b12d6817aeb0');
 raise exception 'No overlap detected';
exception when lock_not_available then
 if sqlerrm<>'SIM_BUSY' then raise; end if;
end $$;
select 'SIM_BUSY' as rejected;
rollback;
