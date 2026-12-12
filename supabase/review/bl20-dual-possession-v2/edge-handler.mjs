import {createVerifier} from './verifier.mjs';
import {makeLedger} from './adapter.mjs';
const PROJECT='https://fsdusofbpwdrdvgexxyw.supabase.co';
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x);
const reply=(status,data)=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'}});
const deny=(status)=>reply(status,{ok:false,trustGranted:false});
export function createHandler({host,anon,service,fetcher=fetch,now=Date.now}){
 const configured=host===PROJECT&&typeof anon==='string'&&anon.length>0&&typeof service==='string'&&service.length>0&&anon!==service;
 const request=(url,opts)=>fetcher(url,{...opts,signal:AbortSignal.timeout(8000)});
 const authenticate=async token=>{
  if(!configured||typeof token!=='string'||token===service||token===anon||token.length>8192||!/^[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+$/.test(token))return null;
  // Validate online before interpreting signed claims. Never accept a caller-selected account/session.
  const r=await request(host+'/auth/v1/user',{headers:{apikey:anon,authorization:'Bearer '+token}});if(!r.ok)return null;
  const user=await r.json();const b=token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/');
  const c=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(b.padEnd(Math.ceil(b.length/4)*4,'=')),x=>x.charCodeAt(0))));
  if(!uuid(user.id)||user.id!==c.sub||!uuid(c.session_id)||user.is_anonymous!==false||c.role!=='authenticated'||c.iss!==host+'/auth/v1'||!(c.aud==='authenticated'||Array.isArray(c.aud)&&c.aud.includes('authenticated'))||!Number.isFinite(c.exp)||c.exp<=now()/1000)return null;
  return {userId:user.id,sessionId:c.session_id};
 };
 const ledger=makeLedger(async(name,args)=>{
  const r=await request(host+'/rest/v1/rpc/'+name,{method:'POST',headers:{apikey:service,authorization:'Bearer '+service,'content-type':'application/json'},body:JSON.stringify(args)});
  if(!r.ok)throw Error('RPC denied');return r.json();
 });
 const verify=createVerifier({ledger,authenticate,now});
 return async req=>{
  try{
   // Native/server-only TEST endpoint. No browser CORS until exact approved origin is reviewed.
   if(req.headers.has('origin'))return deny(403);
   if(req.method!=='POST')return deny(405);
   if(!configured)return deny(503);
   const token=req.headers.get('authorization')?.match(/^Bearer ([^\s]+)$/i)?.[1];if(!token)return deny(401);
   if(!/^application\/json(?:\s*;|$)/i.test(req.headers.get('content-type')||''))return deny(415);
   const n=req.headers.get('content-length');if(n!==null&&(!/^\d+$/.test(n)||Number(n)>2048))return deny(413);
   const reader=req.body?.getReader();if(!reader)return deny(400);
   let length=0;const parts=[];
   while(true){const {done,value}=await reader.read();if(done)break;length+=value.length;if(length>2048){await reader.cancel();return deny(413);}parts.push(value);}
   const all=new Uint8Array(length);let pos=0;for(const part of parts){all.set(part,pos);pos+=part.length;}
   const body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(all));
   const result=await verify(token,body);return reply(result.ok?200:403,result);
  }catch{return deny(400);}
 };
}
