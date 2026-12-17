// Review-only primitive. No database access or authorization grant.
import {callingFingerprint} from './fingerprint.mjs';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const token=/^[A-Za-z0-9_-]{43}$/;
export function transcript(c) {
  for(const field of ['account','session','device','blid','approval'])
    if(typeof c?.[field]!=='string'||!uuid.test(c[field])) throw Error('Invalid context');
  for(const field of ['nonce','fingerprint'])
    if(typeof c[field]!=='string'||!token.test(c[field])) throw Error('Invalid context');
  return new TextEncoder().encode(JSON.stringify(['BHARATHLINK_CALL_BOOTSTRAP_V1',
    c.account,c.session,c.device,c.blid,c.approval,c.nonce,c.fingerprint]));
}
// Context must originate from trusted server state, not client assertions.
// Expiry, live session, approval and atomic consumption remain database duties.
export async function verifyCallingProof(context,jwk,signature,subtle=crypto.subtle) {
  const message=transcript(context);
  if(await callingFingerprint(jwk,subtle)!==context.fingerprint) return false;
  if(!(signature instanceof Uint8Array)||signature.length!==64) return false;
  const key=await subtle.importKey('jwk',{kty:'EC',crv:'P-256',x:jwk.x,y:jwk.y},
    {name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  return subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,message);
}
