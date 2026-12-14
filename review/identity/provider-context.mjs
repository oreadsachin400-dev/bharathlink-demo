// Context comparison only. Inputs must eventually come from trusted server records.
// This is NOT provider signature verification or an authorization decision.
const uuid = v => typeof v === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
export function inspectProviderContext(expected, response, now) {
  const deny = reason => ({contextMatched:false, reason, issuanceAllowed:false, personVerified:false, blid:null});
  if (!expected || !response || !Number.isSafeInteger(now) || now < 0) return deny('INVALID_INPUT');
  for (const k of ['accountId','sessionId','challengeId']) {
    if (!uuid(expected[k]) || expected[k] !== response[k]) return deny('CONTEXT_MISMATCH');
  }
  for (const k of ['provider','audience','purpose']) {
    if (typeof expected[k] !== 'string' || !expected[k].trim() || expected[k] !== response[k]) return deny('CONTEXT_MISMATCH');
  }
  if (expected.purpose !== 'BLID_PERSON_VERIFICATION') return deny('WRONG_PURPOSE');
  if (!Number.isSafeInteger(expected.expiresAt) || !Number.isSafeInteger(response.issuedAt) || !Number.isSafeInteger(response.expiresAt) || response.issuedAt < 0 || response.issuedAt > now || response.expiresAt <= now || expected.expiresAt <= now || response.expiresAt > expected.expiresAt || response.expiresAt-response.issuedAt > 300000) return deny('INVALID_TIME');
  return {contextMatched:true, reason:'PROVIDER_SIGNATURE_VERIFIER_UNAVAILABLE', issuanceAllowed:false, personVerified:false, blid:null};
}
