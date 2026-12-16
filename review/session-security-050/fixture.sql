\set ON_ERROR_STOP on
BEGIN;
CREATE SCHEMA auth;
CREATE SCHEMA blid_app_gate_v1;
CREATE TABLE auth.users(id uuid primary key,is_anonymous boolean,deleted_at timestamptz,banned_until timestamptz);
CREATE TABLE auth.sessions(id uuid primary key,user_id uuid,not_after timestamptz,oauth_client_id uuid);
CREATE TABLE auth.refresh_tokens(session_id uuid,revoked boolean);
CREATE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE AS $$ SELECT current_setting('request.jwt.claims',true)::jsonb $$;
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT (auth.jwt()->>'sub')::uuid $$;
CREATE FUNCTION blid_app_gate_v1.session_valid() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO '' AS $$
select exists(select 1 from auth.sessions s join auth.users u on u.id=s.user_id
where s.id::text=auth.jwt()->>'session_id' and s.user_id=auth.uid()
and auth.jwt()->>'role'='authenticated'
and (s.not_after is null or s.not_after>now())
and not u.is_anonymous and u.deleted_at is null and (u.banned_until is null or u.banned_until<=now()));
$$;
CREATE FUNCTION blid_app_gate_v1.strict_candidate() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO '' AS $$
select coalesce(auth.jwt()->>'iss'='https://synthetic.invalid/auth/v1'
and auth.jwt()->>'aud'='authenticated'
and auth.jwt()->'is_anonymous'='false'::jsonb
and case when jsonb_typeof(auth.jwt()->'exp')='number' then (auth.jwt()->>'exp')::numeric>extract(epoch from statement_timestamp()) else false end
and blid_app_gate_v1.session_valid()
and exists(select 1 from auth.sessions s join auth.refresh_tokens t on t.session_id=s.id where s.id::text=auth.jwt()->>'session_id' and s.oauth_client_id is null and t.revoked is false),false);
$$;
INSERT INTO auth.users VALUES ('00000000-0000-4000-8000-000000000001',false,null,null);
INSERT INTO auth.sessions VALUES ('00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000001',now()+interval '1 hour',null);
INSERT INTO auth.refresh_tokens VALUES ('00000000-0000-4000-8000-000000000002',false);
DO $$
DECLARE base jsonb := jsonb_build_object('sub','00000000-0000-4000-8000-000000000001','session_id','00000000-0000-4000-8000-000000000002','role','authenticated','aud','authenticated','iss','https://synthetic.invalid/auth/v1','is_anonymous',false,'exp',extract(epoch from now()+interval '1 hour')); c record; actual boolean;
BEGIN
FOR c IN SELECT * FROM (VALUES
('valid','{}'::jsonb,true,true),
('expired',jsonb_build_object('exp',0),true,false),
('wrong issuer','{"iss":"wrong"}'::jsonb,true,false),
('wrong audience','{"aud":"wrong"}'::jsonb,true,false),
('anonymous claim','{"is_anonymous":true}'::jsonb,true,false),
('wrong account','{"sub":"00000000-0000-4000-8000-000000000003"}'::jsonb,false,false),
('missing session','{"session_id":"00000000-0000-4000-8000-000000000004"}'::jsonb,false,false),
('wrong role','{"role":"anon"}'::jsonb,false,false)) v(label,patch,old_expected,new_expected)
LOOP
PERFORM set_config('request.jwt.claims',(base||c.patch)::text,true);
IF blid_app_gate_v1.session_valid() IS DISTINCT FROM c.old_expected OR blid_app_gate_v1.strict_candidate() IS DISTINCT FROM c.new_expected THEN RAISE EXCEPTION 'FAIL %',c.label; END IF;
RAISE NOTICE 'PASS expected comparison: %',c.label;
END LOOP;
PERFORM set_config('request.jwt.claims',base::text,true);
UPDATE auth.refresh_tokens SET revoked=true;
IF NOT blid_app_gate_v1.session_valid() OR blid_app_gate_v1.strict_candidate() THEN RAISE EXCEPTION 'FAIL revoked refresh'; END IF;
RAISE NOTICE 'PASS expected comparison: revoked refresh';
DELETE FROM auth.sessions;
IF blid_app_gate_v1.session_valid() OR blid_app_gate_v1.strict_candidate() THEN RAISE EXCEPTION 'FAIL deleted session'; END IF;
RAISE NOTICE 'PASS expected comparison: deleted session';
END $$;
-- Test the exact candidate and rollback files, not a reimplementation.
INSERT INTO auth.sessions VALUES ('00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000001',now()+interval '1 hour',null);
UPDATE auth.refresh_tokens SET revoked=false;
\ir candidate.sql
DO $$
DECLARE base jsonb := jsonb_build_object('sub','00000000-0000-4000-8000-000000000001','session_id','00000000-0000-4000-8000-000000000002','role','authenticated','aud','authenticated','iss','https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1','is_anonymous',false,'exp',extract(epoch from now()+interval '1 hour')); c record;
BEGIN
FOR c IN SELECT * FROM (VALUES ('valid','{}'::jsonb,true),('expired','{"exp":0}'::jsonb,false),('issuer','{"iss":"wrong"}'::jsonb,false),('audience','{"aud":"wrong"}'::jsonb,false),('anonymous','{"is_anonymous":true}'::jsonb,false),('wrong account','{"sub":"00000000-0000-4000-8000-000000000003"}'::jsonb,false),('missing session','{"session_id":"missing"}'::jsonb,false),('wrong role','{"role":"anon"}'::jsonb,false),('malformed expiry','{"exp":"bad"}'::jsonb,false)) v(label,patch,expected)
LOOP
PERFORM set_config('request.jwt.claims',(base||c.patch)::text,true);
IF blid_app_gate_v1.session_valid() IS DISTINCT FROM c.expected THEN RAISE EXCEPTION 'candidate FAIL %',c.label; END IF;
RAISE NOTICE 'candidate PASS %',c.label;
END LOOP;
PERFORM set_config('request.jwt.claims',base::text,true);
UPDATE auth.sessions SET oauth_client_id='00000000-0000-4000-8000-000000000004';
IF blid_app_gate_v1.session_valid() THEN RAISE EXCEPTION 'candidate FAIL OAuth'; END IF;
RAISE NOTICE 'candidate PASS OAuth';
UPDATE auth.sessions SET oauth_client_id=null;
UPDATE auth.refresh_tokens SET revoked=true;
IF blid_app_gate_v1.session_valid() THEN RAISE EXCEPTION 'candidate FAIL revoked'; END IF;
RAISE NOTICE 'candidate PASS revoked';
END $$;
\ir rollback.sql
DO $$ BEGIN
IF NOT blid_app_gate_v1.session_valid() THEN RAISE EXCEPTION 'rollback FAIL'; END IF;
RAISE NOTICE 'rollback PASS original behavior restored';
END $$;
ROLLBACK;
