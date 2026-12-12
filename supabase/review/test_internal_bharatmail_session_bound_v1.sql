-- TEST ONLY. Applied after rolled-back synthetic actual-schema regression. Not production approval.
create schema bl_mail_internal_v1;
revoke all on schema bl_mail_internal_v1 from public,anon,authenticated,service_role;
create unique index bl_mail_effective_address_unique on public.profiles(lower(btrim(coalesce(permanent_bharatmail_address,bharatmail_address,bharatmail_id))));
create function bl_mail_internal_v1.send_internal(p_to_address text,p_subject text,p_body text)
returns table(id uuid,created_at timestamptz)
language plpgsql security definer set search_path='' as $fn$
declare
 v_sender uuid:=auth.uid(); v_session uuid; v_recipient uuid; v_from text; v_to text:=lower(btrim(coalesce(p_to_address,''))); v_id uuid; v_created timestamptz;
begin
 if v_sender is null or coalesce(auth.jwt()->>'role','')<>'authenticated' then raise exception 'AUTH_REQUIRED'; end if;
 begin v_session:=(auth.jwt()->>'session_id')::uuid; exception when invalid_text_representation then raise exception 'SESSION_REQUIRED'; end;
 if v_session is null or not exists(select 1 from auth.sessions s join auth.users u on u.id=s.user_id where s.id=v_session and s.user_id=v_sender and (s.not_after is null or s.not_after>now()) and not u.is_anonymous and u.deleted_at is null and (u.banned_until is null or u.banned_until<=now())) then raise exception 'SESSION_REQUIRED'; end if;
 if v_to !~ '^[a-z0-9][a-z0-9._+-]{0,63}@bharathlink[.]com$' then raise exception 'INVALID_INTERNAL_ADDRESS'; end if;
 if p_subject is null or length(btrim(p_subject)) not between 1 and 200 or p_body is null or length(p_body)>20000 or btrim(p_body)='' then raise exception 'INVALID_CONTENT'; end if;
 perform pg_advisory_xact_lock(hashtextextended('bl-mail-v1:'||v_sender::text,0));
 if (select count(*) from public.bharatmail_messages m where m.sender_user_id=v_sender and m.created_at>now()-interval '1 minute')>=5 or (select count(*) from public.bharatmail_messages m where m.sender_user_id=v_sender and m.created_at>now()-interval '1 day')>=50 then raise exception 'MAIL_RATE_LIMIT'; end if;
 select lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id))) into v_from from public.profiles p where p.user_id=v_sender;
 if v_from is null or v_from !~ '^[a-z0-9][a-z0-9._+-]{0,63}@bharathlink[.]com$' then raise exception 'SENDER_UNAVAILABLE'; end if;
 select p.user_id into v_recipient from public.profiles p join auth.users u on u.id=p.user_id where lower(btrim(coalesce(p.permanent_bharatmail_address,p.bharatmail_address,p.bharatmail_id)))=v_to and not u.is_anonymous and u.deleted_at is null and (u.banned_until is null or u.banned_until<=now());
 if v_recipient is null then raise exception 'RECIPIENT_UNAVAILABLE'; end if;
 insert into public.bharatmail_messages as m(sender_user_id,recipient_user_id,from_address,to_address,subject,body) values(v_sender,v_recipient,v_from,v_to,btrim(p_subject),p_body) returning m.id,m.created_at into v_id,v_created;
 return query select v_id,v_created;
end $fn$;
revoke all on function bl_mail_internal_v1.send_internal(text,text,text) from public,anon,authenticated,service_role;
create function public.send_bharatmail(p_to_address text,p_subject text,p_body text)
returns table(id uuid,created_at timestamptz) language sql security invoker set search_path='' as $f$
select * from bl_mail_internal_v1.send_internal(p_to_address,p_subject,p_body);
$f$;
revoke all on function public.send_bharatmail(text,text,text) from public,anon,authenticated,service_role;
grant usage on schema bl_mail_internal_v1 to authenticated;
grant execute on function bl_mail_internal_v1.send_internal(text,text,text) to authenticated;
grant execute on function public.send_bharatmail(text,text,text) to authenticated;
