// No browser persistence, no account mapping by mobile, and no legacy alias fallback.
function permanentBlidRow(profileOwner=null){
  const label=h('span',{'aria-live':'polite',style:'overflow-wrap:anywhere'},'Checking signed-in TEST account…');
  const row=KvRow('Permanent BLID · TEST account',label);
  const epoch=Supabase._sessionEpoch||0,uid=Supabase.authSubject(),token=Supabase.accessToken;
  const current=()=>epoch===(Supabase._sessionEpoch||0)&&token===Supabase.accessToken&&uid===Supabase.authSubject();
  const clear=()=>{label.textContent='Sign in again to check this TEST account.'};
  const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x);
  if(!token||!uuid(uid)||(profileOwner!==null&&profileOwner!==uid)){clear();return row}
  const controller=new AbortController();
  function retire(){
    controller.abort();clear();
    window.removeEventListener('bl-owner-change',retire);
    window.removeEventListener('pagehide',retire);
    clearTimeout(expiry);
  }
  const expiry=setTimeout(retire,60000);
  window.addEventListener('bl-owner-change',retire);
  window.addEventListener('pagehide',retire);
  (async()=>{
    const claims=JSON.parse(atob(token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
    if(CONFIG.SUPABASE_URL!=='https://fsdusofbpwdrdvgexxyw.supabase.co'||
      claims.iss!==CONFIG.SUPABASE_URL+'/auth/v1'||claims.sub!==uid||
      claims.aud!=='authenticated'||claims.role!=='authenticated'||claims.is_anonymous!==false||
      !uuid(claims.session_id)||!Number.isSafeInteger(claims.exp)||claims.exp*1000<=Date.now())throw Error();
    if(profileOwner===null){
      const account=Store.state?.account;
      const localId=account?.accountId||account?.account_id||account?.id;
      const profile=await Supabase.myProfile();
      if(!current()||controller.signal.aborted||account!==Store.state?.account||
         profile?.user_id!==uid||!localId||!profile.account_id||String(profile.account_id)!==String(localId)){
        label.textContent='Open the signed-in TEST profile to check its BLID';return;
      }
    }
    const result=await Supabase.request('/rest/v1/rpc/blid_test_profile_v2',{
      method:'POST',body:'{}',cache:'no-store',credentials:'omit',redirect:'error',signal:controller.signal
    },false);
    if((LockSecurity.appLockEnabled()&&!LockSecurity._appUnlocked)||!current()||controller.signal.aborted||claims.exp*1000<=Date.now())return retire();
    if(result?.environment!=='TEST'||result.identity_verified!==false)throw Error();
    if(result.status==='NOT_AVAILABLE'&&result.blid===null){
      label.textContent='No BLID returned. Sign in with the originally linked TEST account. If already signed in there, renew your session.';return;
    }
    if(result.status!=='SYNTHETIC_TEST_ONLY'||!uuid(result.blid))throw Error();
    label.textContent=result.blid+' · Synthetic TEST identity · No legal verification';
    if(claims.exp*1000-Date.now()<60000)setTimeout(retire,Math.max(0,claims.exp*1000-Date.now()));
  })().catch(()=>{if(current()&&!controller.signal.aborted)label.textContent='BLID unavailable · TEST session required'});
  return row;
}
