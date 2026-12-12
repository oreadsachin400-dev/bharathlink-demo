// Proof only; does not grant trust. No browser credentials or service keys in this module.
const {subtle}=globalThis.crypto;
const enc=new TextEncoder(), bytes=s=>enc.encode(s);
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const read=(s,n)=>{if(typeof s!=='string'||! /^[A-Za-z0-9_-]+$/.test(s)||s.length!==Math.ceil(n*8/6))throw Error('encoding');const a=Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0));if(a.length!==n||b64(a)!==s)throw Error('encoding');return a;};
const uuid=s=>typeof s==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s);
const pub=j=>{if(!j||Object.keys(j).sort().join(',')!=='crv,kty,x,y'||j.kty!=='EC'||j.crv!=='P-256')throw Error('public key');read(j.x,32);read(j.y,32);return {kty:j.kty,crv:j.crv,x:j.x,y:j.y};};
const same=(a,b)=>JSON.stringify(pub(a))===JSON.stringify(pub(b));
const hex=async b=>Array.from(new Uint8Array(await subtle.digest('SHA-256',b)),v=>v.toString(16).padStart(2,'0')).join('');
const equal=(a,b)=>{if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0;};
const validPrincipal=p=>p&&uuid(p.userId)&&uuid(p.sessionId);
const domain='BHARATHLINK_DUAL_POSSESSION_REVIEW_V2';
export function createVerifier({ledger,authenticate,now=Date.now}){
 // authenticate must independently validate the bearer token and live session;
 // never use caller-provided user or session IDs. Ledger must enforce the SQL gates.
 return async function handle(token,body){
  const denied={ok:false,trustGranted:false};
  try{
   const p=await authenticate(token);if(!validPrincipal(p)||!body||!uuid(body.requestId))return denied;
   const {userId,sessionId}=p,requestId=body.requestId;
   if(body.operation==='start'){
    if(Object.keys(body).sort().join(',')!=='operation,requestId')return denied;
    const r=await ledger.lookup({userId,sessionId,requestId});if(!r||!uuid(r.deviceId))return denied;
    const ecdhPublic=pub(r.ecdhPublic),signingPublic=pub(r.signingPublic);if(same(ecdhPublic,signingPublic))return denied;
    const ep=await subtle.importKey('jwk',ecdhPublic,{name:'ECDH',namedCurve:'P-256'},false,[]);
    await subtle.importKey('jwk',signingPublic,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
    const server=await subtle.generateKey({name:'ECDH',namedCurve:'P-256'},false,['deriveBits']);
    const serverPublic=pub((({kty,crv,x,y})=>({kty,crv,x,y}))(await subtle.exportKey('jwk',server.publicKey)));
    const salt=crypto.getRandomValues(new Uint8Array(32));const id=crypto.randomUUID(),expires=Math.min(now()+90000,r.expiresAt);
    if(!Number.isSafeInteger(expires)||expires<=now())return denied;
    const c={domain,userId,sessionId,requestId,deviceId:r.deviceId,id,expires,ecdhPublic,signingPublic,serverPublic,salt:b64(salt)};
    const transcript=JSON.stringify(c);
    const secret=await subtle.deriveBits({name:'ECDH',public:ep},server.privateKey,256);
    const root=await subtle.importKey('raw',secret,'HKDF',false,['deriveKey']);
    const mac=await subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:bytes('BL-DUAL-KEY-V2\n'+transcript)},root,{name:'HMAC',hash:'SHA-256',length:256},false,['sign']);
    const tag=await subtle.sign('HMAC',mac,bytes(transcript));
    const stored=await ledger.issue({userId,sessionId,requestId,transcript,tagHash:await hex(tag)});
    if(stored!==id)return denied;
    return {ok:true,challenge:c,trustGranted:false};
   }
   if(body.operation!=='finish'||Object.keys(body).sort().join(',')!=='id,operation,requestId,signature,tag'||!uuid(body.id))return denied;
   const id=body.id,claimed=await ledger.claim({userId,sessionId,requestId,id});if(!claimed)return denied;
   let tagHash='',transcriptHash='',signatureVerified=false;
   try{
    const c=JSON.parse(claimed.transcript);transcriptHash=await hex(bytes(claimed.transcript));
    if(c.domain!==domain||c.userId!==userId||c.sessionId!==sessionId||c.requestId!==requestId||c.id!==id||c.expires<=now()||JSON.stringify(c)!==claimed.transcript)throw Error('context');
    tagHash=await hex(read(body.tag,32));const sig=read(body.signature,64);
    const sp=await subtle.importKey('jwk',pub(c.signingPublic),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
    signatureVerified=equal(tagHash,claimed.expectedTagHash)&&await subtle.verify({name:'ECDSA',hash:'SHA-256'},sp,sig,bytes(claimed.transcript+'\n'+body.tag));
   }catch{}
   // Always finish a claimed attempt, including malformed or false proofs.
   const outcome=await ledger.finish({userId,sessionId,requestId,id,tagHash,transcriptHash,signatureVerified});
   if(signatureVerified!==true||outcome?.dualPossessionProven!==true||outcome?.trustGranted!==false||outcome?.requestId!==requestId)return denied;
   return {ok:true,dualPossessionProven:true,requestId,deviceId:outcome.deviceId,trustGranted:false};
  }catch{return denied;}
 };
}
