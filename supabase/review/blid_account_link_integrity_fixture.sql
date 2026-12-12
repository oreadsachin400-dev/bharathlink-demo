-- REVIEW ONLY: synthetic account linking; never deploy to public schema.
begin;
create temporary table identity_fixture(blid uuid primary key, subject uuid unique not null);
create temporary table account_link_fixture(account_id uuid primary key, blid uuid unique not null references identity_fixture(blid));
do $$
declare a uuid:=gen_random_uuid(); b uuid:=gen_random_uuid(); i uuid:=gen_random_uuid(); s uuid:=gen_random_uuid(); j uuid:=gen_random_uuid();
begin
 insert into identity_fixture values(i,s);
 insert into account_link_fixture values(a,i);
 begin insert into account_link_fixture values(b,i); raise exception 'duplicate BLID accepted'; exception when unique_violation then null; end;
 insert into identity_fixture values(j,gen_random_uuid());
 begin insert into account_link_fixture values(a,j); raise exception 'duplicate account accepted'; exception when unique_violation then null; end;
 begin insert into identity_fixture values(gen_random_uuid(),s); raise exception 'duplicate subject accepted'; exception when unique_violation then null; end;
 begin insert into account_link_fixture values(b,gen_random_uuid()); raise exception 'unknown BLID accepted'; exception when foreign_key_violation then null; end;
 if not exists(select 1 from account_link_fixture where account_id=a and blid=i) then raise exception 'original binding lost'; end if;
end $$;
select 'PASS: five synthetic account-link integrity checks' as result;
rollback;