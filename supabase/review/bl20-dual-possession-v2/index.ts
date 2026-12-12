// TEST only, proof-only, no device activation. Browser origin access deliberately disabled.
import {createHandler} from "./edge-handler.mjs";
Deno.serve(createHandler({
 host:Deno.env.get("SUPABASE_URL"),anon:Deno.env.get("SUPABASE_ANON_KEY"),
 service:Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")
}));
