// REVIEW ONLY: integration boundary. No live adapter or endpoint.
// Existing release hold is intentionally unconditional until formal approval.
export async function authenticateIntegratedCall({transaction,sessionId,callId,signature}){
 const denied={allowed:false,reason:'CALL_AUTHENTICATION_FAILED'};
 // Never trust caller-provided release state or a positive mock adapter.
 return denied;
}
// Required before replacing denial:
// 1. Validate JWT and derive actor/session on server.
// 2. Resolve canonical trusted device and exact invitation/recipient.
// 3. Lock authority, session, membership, device and release state.
// 4. Verify full signed transcript with authoritative public key.
// 5. Revalidate expiry/revocation and atomically consume challenge and record acceptance.
// 6. Commit before returning evidence; recipient must recheck current revocation.
// Existing authenticate-call.mjs is a review primitive, not a deployable endpoint.
