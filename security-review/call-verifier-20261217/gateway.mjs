// Isolated adapter, not a deployed endpoint. Dependencies must be trusted server
// implementations; never accept them or verified claims from an HTTP caller.
import {verifyCallingProof} from './signature.mjs';
export function createReviewGateway({verifySession,loadChallenge,withRestrictedTransaction}) {
  return async function finish({bearer,nonce,signature}) {
    if(typeof bearer!=='string'||!bearer.length||bearer.length>16384||
       typeof nonce!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(nonce)) return false;
    if(!(signature instanceof Uint8Array)||signature.length!==64) return false;
    const proof=signature.slice();
    let claims;
    try { claims=await verifySession(bearer); } catch { return false; }
    const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    if(!claims||claims.role!=='authenticated'||claims.is_anonymous!==false||
       typeof claims.sub!=='string'||!uuid.test(claims.sub)||
       typeof claims.session_id!=='string'||!uuid.test(claims.session_id)) return false;
    // Challenge and public key must be loaded from authoritative server state.
    const record=await loadChallenge(nonce,claims.sub,claims.session_id);
    if(!record) return false;
    const c=Object.freeze({...record.context});
    const jwk=Object.freeze({...record.publicKey});
    if(c.nonce!==nonce||c.account!==claims.sub||c.session!==claims.session_id||
       !Number.isSafeInteger(record.expiresAt)||record.expiresAt<=Date.now()) return false;
    if(!await verifyCallingProof(c,jwk,proof)) return false;
    // The database must independently recheck live session, expiry, approval,
    // fingerprint and atomically consume the challenge. No grants are made here.
    return withRestrictedTransaction(async db=>{
      const role=await db.query('select current_user as role');
      if(role.rows?.[0]?.role!=='blid_bootstrap_verifier_candidate') return false;
      const result=await db.query(
        'select blid_call_test.finish_bootstrap_candidate($1,$2,$3,$4,$5,$6,$7,$8,$9) as ok',
        [c.nonce,c.account,c.session,c.device,c.blid,c.fingerprint,jwk.x,jwk.y,c.approval]);
      return result.rows?.[0]?.ok===true;
    });
  };
}
