import {verify,createPublicKey} from 'node:crypto';
// Synthetic review primitive only; key must come from trusted server configuration.
export function verifySyntheticResponse(payload, signature, trustedKey) {
  try {
    if (!Buffer.isBuffer(payload)||payload.length===0||payload.length>16384||typeof signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
    const sig=Buffer.from(signature,'base64url');
    if(sig.length!==64||sig.toString('base64url')!==signature)return false;
    const key=createPublicKey(trustedKey);
    if(key.asymmetricKeyType!=='ed25519')return false;
    return verify(null,payload,key,sig);
  } catch {return false;}
}
