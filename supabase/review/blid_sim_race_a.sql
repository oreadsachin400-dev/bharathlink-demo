-- Disposable fixtures. Launch B from a second connection during the 10s window.
begin;
do $$
begin
 insert into blid_core_v1_test.identities(blid,synthetic_subject) values('e9b7fe7a-c5ec-4b1e-a0b4-99c325de24ce',gen_random_uuid());
 insert into blid_core_v1_test.identity_devices(device_token,blid) values('b9f7eb3b-eb49-445a-a100-92cdd30782b3','e9b7fe7a-c5ec-4b1e-a0b4-99c325de24ce');
 insert into blid_sim_test.channels values('b9f7eb3b-eb49-445a-a100-92cdd30782b3','SIMULATED_NATIVE');
 insert into blid_core_v1_test.mobile_bindings(id,blid,number_token) values('036f246a-9334-4165-971e-3be7705380bf','e9b7fe7a-c5ec-4b1e-a0b4-99c325de24ce',gen_random_uuid());
 -- Pause only on this synthetic number's lock, before the shared BLID lock.
 perform pg_advisory_xact_lock(hashtextextended('sim:036f246a-9334-4165-971e-3be7705380bf',0));
 perform pg_sleep(10);
 if blid_sim_test.stage('e9b7fe7a-c5ec-4b1e-a0b4-99c325de24ce','036f246a-9334-4165-971e-3be7705380bf','b9f7eb3b-eb49-445a-a100-92cdd30782b3',1,'PHYSICAL','78ff8fe5-8702-4875-8c0e-b12d6817aeb0') is null then raise exception 'no winner'; end if;
 if blid_sim_test.stage('e9b7fe7a-c5ec-4b1e-a0b4-99c325de24ce','036f246a-9334-4165-971e-3be7705380bf','b9f7eb3b-eb49-445a-a100-92cdd30782b3',1,'PHYSICAL','78ff8fe5-8702-4875-8c0e-b12d6817aeb0') is not null then raise exception 'duplicate winner'; end if;
end $$;
select count(*) as staged_rows from blid_sim_test.bindings where mobile='036f246a-9334-4165-971e-3be7705380bf';
rollback;
