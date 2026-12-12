-- REVIEW ONLY. Temporary synthetic fixtures, no live mail sending. Run only in owner-authorized isolated test environment.
begin;
create temporary table bl_mail_fixture_profiles(user_id uuid primary key, permanent_bharatmail_address text,bharatmail_address text not null,bharatmail_id text) on commit drop;
create temporary table bl_mail_fixture_messages(id uuid default gen_random_uuid(), sender_user_id uuid not null, recipient_user_id uuid not null, from_address text not null,to_address text not null,subject text not null,body text not null,created_at timestamptz default now()) on commit drop;
create function pg_temp.bl_mail_send_review(p_to_address text,p_subject text,p_body text)
returns table(id uuid,created_at timestamptz) language plpgsql security invoker set search_path='' as $fn$
declare
 v_sender uuid := auth.uid(); v_recipient uuid; v_from text; v_to text := lower(btrim(coalesce(p_to_address,''))); v_count bigint; v_id uuid; v_created timestamptz;
begin
 if v_sender is null then raise exception 'AUTH_REQUIRED'; end if;
 if v_to !~ '^[a-z0-9][a-z0-9._+-]{0,63}@bharathlink[.]com$' then raise exception 'INVALID_INTERNAL_ADDRESS'; end if;
 if p_subject is null or length(btrim(p_subject)) not between 1 and 200 or p_body is null or length(p_body)>20000 or btrim(p_body)='' then raise exception 'INVALID_CONTENT'; end if;
 select lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id))) into v_from from pg_temp.bl_mail_fixture_profiles p where p.user_id=v_sender;
 if v_from is null or v_from !~ '^[a-z0-9][a-z0-9._+-]{0,63}@bharathlink[.]com$' then raise exception 'SENDER_UNAVAILABLE'; end if;
 select count(*) into v_count from pg_temp.bl_mail_fixture_profiles p where lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id)))=v_from;
 if v_count<>1 then raise exception 'SENDER_UNAVAILABLE'; end if;
 select count(*) into v_count from pg_temp.bl_mail_fixture_profiles p where lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id)))=v_to;
 if v_count<>1 then raise exception 'RECIPIENT_UNAVAILABLE'; end if;
 select p.user_id into strict v_recipient from pg_temp.bl_mail_fixture_profiles p where lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id)))=v_to;
 insert into pg_temp.bl_mail_fixture_messages as m(sender_user_id,recipient_user_id,from_address,to_address,subject,body) values(v_sender,v_recipient,v_from,v_to,btrim(p_subject),p_body) returning m.id,m.created_at into v_id,v_created;
 return query select v_id,v_created;
end $fn$;
revoke all on function pg_temp.bl_mail_send_review(text,text,text) from public,anon,authenticated,service_role;
do $test$
declare a uuid:=gen_random_uuid(); b uuid:=gen_random_uuid(); c uuid:=gen_random_uuid(); d uuid:=gen_random_uuid(); e text; 
begin
 insert into pg_temp.bl_mail_fixture_profiles values(a,'synthetic-a@bharathlink.com','old-a@bharathlink.in',null),(b,null,'synthetic-b@bharathlink.com',null);
 perform set_config('request.jwt.claim.sub',a::text,true);
 perform pg_temp.bl_mail_send_review(' SYNTHETIC-B@bharathlink.com ',' subject ','test');
 if not exists(select 1 from pg_temp.bl_mail_fixture_messages where sender_user_id=a and recipient_user_id=b and from_address='synthetic-a@bharathlink.com' and subject='subject') then raise exception 'test valid send failed'; end if;
 for e in select unnest(array['external@example.invalid','synthetic-b@bharathlink.in','unknown@bharathlink.com']) loop
  begin perform pg_temp.bl_mail_send_review(e,'subject','body'); raise exception 'UNEXPECTED_SUCCESS'; exception when others then if sqlerrm not in ('INVALID_INTERNAL_ADDRESS','RECIPIENT_UNAVAILABLE') then raise; end if; end;
 end loop;
 begin perform pg_temp.bl_mail_send_review('synthetic-b@bharathlink.com','','body'); raise exception 'UNEXPECTED_SUCCESS'; exception when others then if sqlerrm<>'INVALID_CONTENT' then raise; end if; end;
 begin perform pg_temp.bl_mail_send_review('synthetic-b@bharathlink.com','subject',repeat('x',20001)); raise exception 'UNEXPECTED_SUCCESS'; exception when others then if sqlerrm<>'INVALID_CONTENT' then raise; end if; end;
 insert into pg_temp.bl_mail_fixture_profiles values(c,null,'SYNTHETIC-B@bharathlink.com',null);
 begin perform pg_temp.bl_mail_send_review('synthetic-b@bharathlink.com','subject','body'); raise exception 'UNEXPECTED_SUCCESS'; exception when others then if sqlerrm<>'RECIPIENT_UNAVAILABLE' then raise; end if; end;
 perform set_config('request.jwt.claim.sub',d::text,true);
 begin perform pg_temp.bl_mail_send_review('synthetic-a@bharathlink.com','subject','body'); raise exception 'UNEXPECTED_SUCCESS'; exception when others then if sqlerrm<>'SENDER_UNAVAILABLE' then raise; end if; end;
 perform set_config('request.jwt.claim.sub',b::text,true);
 begin perform pg_temp.bl_mail_send_review('synthetic-a@bharathlink.com','subject','body'); raise exception 'UNEXPECTED_SUCCESS'; exception when others then if sqlerrm<>'SENDER_UNAVAILABLE' then raise; end if; end;
 perform set_config('request.jwt.claim.sub','',true);
 perform set_config('request.jwt.claims','{}',true);
 begin perform pg_temp.bl_mail_send_review('synthetic-a@bharathlink.com','subject','body'); raise exception 'UNEXPECTED_SUCCESS'; exception when others then if sqlerrm<>'AUTH_REQUIRED' then raise; end if; end;
 if (select count(*) from pg_temp.bl_mail_fixture_messages)<>1 then raise exception 'unexpected insert'; end if;
 if has_function_privilege('anon','pg_temp.bl_mail_send_review(text,text,text)','EXECUTE') or has_function_privilege('authenticated','pg_temp.bl_mail_send_review(text,text,text)','EXECUTE') then raise exception 'unsafe grant'; end if;
end $test$;
rollback;
select '12 checks passed; fixture transaction rolled back' as review_result;