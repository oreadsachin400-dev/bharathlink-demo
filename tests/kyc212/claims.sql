-- TEST ONLY. Claims must originate from a signature-verifying trusted gateway.
-- This function does not verify JWT signatures and must not be exposed as an RPC.
create function auth212.claims_live(j jsonb) returns boolean
language plpgsql security invoker set search_path='' as $$
declare expiry timestamptz; sid uuid; uid uuid;
begin
 if jsonb_typeof(j) is distinct from 'object'
 or j->>'iss' is distinct from 'https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1'
 or j->'aud' is distinct from '"authenticated"'::jsonb
 or j->>'role' is distinct from 'authenticated'
 or j->'is_anonymous' is distinct from 'false'::jsonb
 or jsonb_typeof(j->'exp') is distinct from 'number'
 or jsonb_typeof(j->'sub') is distinct from 'string'
 or jsonb_typeof(j->'session_id') is distinct from 'string'
 then return false; end if;
 if (j->>'exp') !~ '^[0-9]{1,12}$' then return false; end if;
 expiry:=to_timestamp((j->>'exp')::double precision);
 sid:=(j->>'session_id')::uuid;
 uid:=(j->>'sub')::uuid;
 return auth212.lock_live(sid,uid,expiry);
exception when invalid_text_representation or datetime_field_overflow or numeric_value_out_of_range then return false;
end $$;
revoke all on function auth212.claims_live(jsonb) from public,anon,authenticated,service_role;
