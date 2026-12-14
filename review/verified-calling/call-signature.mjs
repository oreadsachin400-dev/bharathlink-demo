// REVIEW ONLY: cryptographic primitive, not an authorization endpoint.
// Server must load the trusted device key and expected context from authoritative
// storage, check live session/authority/revocation, and atomically consume nonce.
import { createPublicKey, verify } from 'node:crypto';
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const fields = ['callId','callerId','recipientId','organizationId','endpointId','authorityId','deviceId','nonce'];
export function transcript(context) {
  if (!context || !fields.every(k => typeof context[k] === 'string' && uuid.test(context[k]))) throw new Error('Invalid context');
  if (!Number.isSafeInteger(context.issuedAt) || !Number.isSafeInteger(context.expiresAt) ||
      context.issuedAt < 0 || context.expiresAt <= context.issuedAt ||
      context.expiresAt-context.issuedAt > 60000) throw new Error('Invalid lifetime');
  return Buffer.from(JSON.stringify(['BHARATHLINK_ORG_CALL_V1',...fields.map(k=>context[k]),context.issuedAt,context.expiresAt]),'utf8');
}
export function verifyCallSignature({expectedContext, trustedPublicJwk, signature}, now=Date.now()) {
  try {
    const bytes=transcript(expectedContext);
    if (!Number.isSafeInteger(now) || now < expectedContext.issuedAt || now >= expectedContext.expiresAt) return false;
    if (trustedPublicJwk?.kty !== 'EC' || trustedPublicJwk.crv !== 'P-256' || 'd' in trustedPublicJwk) return false;
    if (typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
    const sig=Buffer.from(signature,'base64url');
    if(sig.length!==64 || sig.toString('base64url')!==signature) return false;
    const key=createPublicKey({key:trustedPublicJwk,format:'jwk'});
    return verify('sha256',bytes,{key,dsaEncoding:'ieee-p1363'},sig);
  } catch { return false; }
}
// A true result means signature validity ONLY. Never directly display AUTHENTICATED.
