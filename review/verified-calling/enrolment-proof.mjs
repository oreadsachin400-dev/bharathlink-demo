// Offline TEST candidate. No trust grant or database mutation.
import {webcrypto,randomBytes} from 'node:crypto';
const {subtle}=webcrypto;
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x);
export async function fingerprint(jwk){
 if(jwk?.kty!=='EC'||jwk.crv!=='P-256'||'d' in jwk||![jwk.x,jwk.y].every(x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x)))throw Error('Invalid public key');
 await subtle.importKey('jwk',{kty:'EC',crv:'P-256',x:jwk.x,y:jwk.y},{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
 return Buffer.from(await subtle.digest('SHA-256',Buffer.from(JSON.stringify({crv:'P-256',kty:'EC',x:jwk.x,y:jwk.y})))).toString('base64url');
}
export async function issue({account,session,device,jwk},now=Date.now()){
 if(![account,session,device].every(uuid))throw Error('Invalid context');
 return Object.freeze({audience:'fsdusofbpwdrdvgexxyw',purpose:'SYNTHETIC_CALL_DEVICE_ENROLMENT',account,session,device,key:await fingerprint(jwk),nonce:randomBytes(32).toString('base64url'),issued:now,expires:now+60000});
}
export function transcript(c){return Buffer.from(JSON.stringify([c.audience,c.purpose,c.account,c.session,c.device,c.key,c.nonce,c.issued,c.expires]));}
export async function verify(c,{account,session,device,jwk,signature},now=Date.now()){
 try{
 if(c.audience!=='fsdusofbpwdrdvgexxyw'||c.purpose!=='SYNTHETIC_CALL_DEVICE_ENROLMENT'||c.account!==account||c.session!==session||c.device!==device||now<c.issued||now>=c.expires||c.expires-c.issued!==60000||await fingerprint(jwk)!==c.key||typeof signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(signature))return false;
 const sig=Buffer.from(signature,'base64url');if(sig.length!==64||sig.toString('base64url')!==signature)return false;
 const key=await subtle.importKey('jwk',{kty:'EC',crv:'P-256',x:jwk.x,y:jwk.y},{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
 return await subtle.verify({name:'ECDSA',hash:'SHA-256'},key,sig,transcript(c));
 }catch{return false;}
}
// Caller must load challenge from trusted storage and independently validate live session,
// operator approval and atomic one-time consumption. A true result alone grants no trust.
