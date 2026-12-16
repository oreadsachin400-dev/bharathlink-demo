// TEST-only diagnostic. Caller supplies in-memory token and trusted transport.
// No storage, logging, or token returned. Do not interpret network errors as denial.
export async function verifyLogout({token,rpc,logout}) {
  if(typeof token!=='string'||!token) return 'INCONCLUSIVE';
  try {
    const before=await rpc('get_my_blid_status_v1',{},token);
    if(before?.environment!=='TEST'||before?.identity_state!=='NOT_ISSUED') return 'INCONCLUSIVE';
    await logout(token);
    try {
      await rpc('get_my_blid_status_v1',{},token);
      return 'FAIL_ACCESS_RETAINED';
    } catch(e) {
      // Existing transport exposes only HTTP status, not server error code.
      // 400 may represent SESSION_REQUIRED but cannot establish that alone.
      return ['HTTP_401','HTTP_403'].includes(e?.message)?'PASS_DENIED':'INCONCLUSIVE';
    }
  } catch { return 'INCONCLUSIVE'; }
}
