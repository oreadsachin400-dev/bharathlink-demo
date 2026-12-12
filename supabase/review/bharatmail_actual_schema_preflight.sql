-- REVIEW ONLY. Real table contract; temporary function, no API publication or live mail.
begin;
create function pg_temp.bl_mail_send_review(p_to_address text,p_subject text,p_body text)
returns table(id uuid,created_at timestamptz) language plpgsql security invoker set search_path='' as $fn$
declare
 v_sender uuid := auth.uid(); v_recipient uuid; v_from text; v_to text := lower(btrim(coalesce(p_to_address,''))); v_count bigint; v_id uuid; v_created timestamptz;
begin
 if v_sender is null then raise exception 'AUTH_REQUIRED'; end if;
 if v_to !~ '^[a-z0-9][a-z0-9._+-]{0,63}@bharathlink[.]com$' then raise exception 'INVALID_INTERNAL_ADDRESS'; end if;
 if p_subject is null or length(btrim(p_subject)) not between 1 and 200 or p_body is null or length(p_body)>20000 or btrim(p_body)='' then raise exception 'INVALID_CONTENT'; end if;
 select lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id))) into v_from from public.profiles p where p.user_id=v_sender;
 if v_from is null or v_from !~ '^[a-z0-9][a-z0-9._+-]{0,63}@bharathlink[.]com$' then raise exception 'SENDER_UNAVAILABLE'; end if;
 select count(*) into v_count from public.profiles p where lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id)))=v_from;
 if v_count<>1 then raise exception 'SENDER_UNAVAILABLE'; end if;
 select count(*) into v_count from public.profiles p where lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id)))=v_to;
 if v_count<>1 then raise exception 'RECIPIENT_UNAVAILABLE'; end if;
 select p.user_id into strict v_recipient from public.profiles p where lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id)))=v_to;
 insert into public.bharatmail_messages as m(sender_user_id,recipient_user_id,from_address,to_address,subject,body) values(v_sender,v_recipient,v_from,v_to,btrim(p_subject),p_body) returning m.id,m.created_at into v_id,v_created;
 return query select v_id,v_created;
end $fn$;
revoke all on function pg_temp.bl_mail_send_review(text,text,text) from public,anon,authenticated,service_role;

do $test$
declare r uuid:=gen_random_uuid();
begin
 if exists(select 1 from public.profiles where user_id=r) then raise exception 'unexpected synthetic id collision'; end if;
 perform set_config('request.jwt.claim.sub','',true);
 perform set_config('request.jwt.claims','{}',true);
 begin
 perform pg_temp.bl_mail_send_review('synthetic@bharathlink.com','test','test');
 raise exception 'unexpected success';
 exception when others then if sqlerrm<>'AUTH_REQUIRED' then raise; end if; end;
 perform set_config('request.jwt.claim.sub',r::text,true);
 begin
 perform pg_temp.bl_mail_send_review('synthetic@bharathlink.com','test','test');
 raise exception 'unexpected success';
 exception when others then if sqlerrm<>'SENDER_UNAVAILABLE' then raise; end if; end;
 if has_function_privilege('anon','pg_temp.bl_mail_send_review(text,text,text)','EXECUTE') or has_function_privilege('authenticated','pg_temp.bl_mail_send_review(text,text,text)','EXECUTE') then raise exception 'unsafe grant'; end if;
end $test$;
rollback;
select 'PASS: real schema missing-auth and absent-sender denial; client execute blocked; rollback' as result;