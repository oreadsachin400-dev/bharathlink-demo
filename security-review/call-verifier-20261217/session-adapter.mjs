// Review-only adapter. invokeTrustedVerifier must be a trusted server dependency
// backed by the existing durable KYC verifier, not an HTTP caller or decoded JWT.
// Transport, key snapshot authority and deployment remain unimplemented.
const issuer='https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export function createSessionAdapter(invokeTrustedVerifier,{timeoutMs=2000}={}){
 if(typeof invokeTrustedVerifier!=='function'||!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>5000)throw new TypeError('invalid verifier configuration');
 return async function verifySession(bearer){
  if(typeof bearer!=='string'||!bearer.length||bearer.length>16384)return null;
  let timer;
  const controller=new AbortController();
  try{
   const c=await Promise.race([
    Promise.resolve().then(()=>invokeTrustedVerifier(bearer,controller.signal)),
    new Promise(resolve=>{timer=setTimeout(()=>{controller.abort();resolve(null);},timeoutMs);})
   ]);
   const now=Math.floor(Date.now()/1000);
   if(!c||c.iss!==issuer||c.aud!=='authenticated'||c.role!=='authenticated'||c.is_anonymous!==false||
      !Number.isSafeInteger(c.exp)||c.exp<=now||!Number.isSafeInteger(c.iat)||c.iat>now||
      (c.nbf!==undefined&&(!Number.isSafeInteger(c.nbf)||c.nbf>now))||
      typeof c.sub!=='string'||!uuid.test(c.sub)||typeof c.session_id!=='string'||!uuid.test(c.session_id))return null;
   return Object.freeze({sub:c.sub,session_id:c.session_id,role:c.role,is_anonymous:false});
  }catch{return null;}finally{clearTimeout(timer);}
 };
}
