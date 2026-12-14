// Standalone sign-in flow. No restoration of app state, session storage or token exports.
function guidedBlid() {
  const base = 'https://fsdusofbpwdrdvgexxyw.supabase.co';
  if (CONFIG.SUPABASE_URL !== base || !window.isSecureContext) return;
  // SHA-256 of each approved UUID and UUID|synthetic BLID, in A/B order.
  const expected = ["18dc18bad6153affde9d86272633f83bddf4dbdb3172d646f74e390205a4e518","bf96932a3e0236a270480daf7547772afb6c4772f3a5ed037b00898dff72c8dd","86cc0d082c3e8634096b89db7d8a285c527597b412a32d2bc00e5a384b8157e4","ac06b922b7c6f07b2dc24e1d13bd7d0523dbf1b2336ef94522286b0178efa4fd"];
  const rpc = '/rest/v1/rpc/blid_test_profile_v2';
  const digest = async s => Array.from(new Uint8Array(await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(s))), x => x.toString(16).padStart(2,'0')).join('');
  const email = h('input',{type:'email',class:'input',required:true,autocomplete:'username'});
  const pass = h('input',{type:'password',class:'input',required:true,autocomplete:'current-password'});
  const submit = Button('Sign in as A',{type:'submit'});
  const progress = h('p',{role:'status'});
  const log = h('ol',{'aria-live':'polite'});
  const view = h('div');
  const form = h('form',{class:'stack',onSubmit:run},
    h('label',null,'TEST email',email), h('label',null,'Password',pass),submit);
  const root = document.getElementById('app');
  root.replaceChildren(h('main',{style:'max-width:34rem;margin:auto;padding:20px;overflow:auto;max-height:92dvh'},
    h('h1',null,'BLID session check'),
    h('p',null,'Use only the two dedicated TEST accounts. Sign in as A, then B. This check signs out its own sessions. Keep this tab open until expiry.'),
    form,progress,log,view));
  let first, busy = false;
  const note = text => log.append(h('li',null,text));
  const requireCheck = (ok,label) => { if (!ok) throw Error(label); };
  async function post(path, body, token) {
    const headers = {apikey:CONFIG.SUPABASE_PUBLISHABLE_KEY,'Content-Type':'application/json'};
    if (token) headers.Authorization = 'Bearer '+token;
    const response = await fetch(base+path,{method:'POST',headers,body:JSON.stringify(body),
      credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(15000)});
    return {code:response.status,data:await response.json().catch(()=>null)};
  }
  async function own(session) {
    const {code,data} = await post(rpc,{},session.jwt);
    requireCheck(code===200 && data?.status==='SYNTHETIC_TEST_ONLY' &&
      data.environment==='TEST' && data.identity_verified===false &&
      await digest(session.id+'|'+data.blid)===expected[session.i+1],'own mapping');
    return data.blid;
  }
  async function logout(s) {
    if (!s || s.closed) return;
    const {code} = await post('/auth/v1/logout?scope=local',{},s.jwt);
    requireCheck(code===204 || code===200,'server logout');
    s.closed=true;
  }
  async function run(event) {
    event.preventDefault();
    if (busy) return;
    busy=true;
    submit.disabled=true;
    const i=first?2:0, label=i?'B':'A';
    let current;
    try {
      progress.textContent='Checking '+label+'…';
      const pending=post('/auth/v1/token?grant_type=password',{email:email.value.trim(),password:pass.value});
      form.reset();
      const {code,data}=await pending;
      if (code!==200 || !data?.access_token) {
        progress.textContent='Sign-in failed. Check the TEST details and retry.';
        return;
      }
      current={jwt:data.access_token,id:data.user.id,i};
      const claims=JSON.parse(atob(current.jwt.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
      requireCheck(await digest(current.id)===expected[i] && claims.sub===current.id &&
        claims.iss===base+'/auth/v1' && claims.is_anonymous===false &&
        Number.isSafeInteger(claims.exp),'dedicated TEST account '+label);
      current.exp=claims.exp*1000;
      const blid=await own(current);
      // Exercise the actual app panel as well as the independent fixture assertion.
      Supabase.setAccessToken(current.jwt);
      const panel=blidPanel();
      view.replaceChildren(panel);
      const button=panel.querySelector('button');
      button.click();
      for(let n=0;n<240 && button.disabled;n++) await new Promise(r=>setTimeout(r,50));
      requireCheck(panel.textContent.includes(blid),'profile display');
      Supabase.setAccessToken(null);
      view.replaceChildren();
      note(label+' • Own mapping and profile passed');
      if (!first) {
        first=current;
        submit.textContent='Sign in as B';
        progress.textContent='Now use TEST account B in this tab.';
        return;
      }
      form.hidden=true;
      for (const [s,other] of [[first,current],[current,first]]) {
        const r=await post(rpc,{p_user:other.id},s.jwt);
        requireCheck((r.code===404 && r.data?.code==='PGRST202') ||
          (r.code===403 && r.data?.code==='42501'),'cross-account selector');
      }
      note('Both foreign account selectors rejected');
      await logout(first);
      const replay=await post(rpc,{},first.jwt);
      requireCheck(Date.now()<first.exp && (replay.code===401 ||
        (replay.code===200 && replay.data?.status==='NOT_AVAILABLE' && replay.data.blid===null)),
        'revoked A session');
      await own(current);
      note('A revoked before expiry • B still mapped');
      await logout(current);
      note('B signed out');
      progress.textContent='Keep this tab open. Checking natural JWT expiry after '+
        new Date(current.exp+65000).toLocaleTimeString()+'. Return to this tab if Chrome suspends it.';
      const wait=current.exp+65000-Date.now();
      if (wait>0) await new Promise(r=>setTimeout(r,wait));
      const expired=await post(rpc,{},current.jwt);
      requireCheck(expired.code===401 && /expir/i.test(expired.data?.message||''),'JWT expiration response');
      note('Original B token explicitly rejected as expired');
      progress.textContent='Complete • All signed checks passed';
    } catch (e) {
      Supabase.setAccessToken(null);
      view.replaceChildren();
      form.hidden=true;
      const cleanup=await Promise.allSettled([logout(first),logout(current)]);
      const failure=e.name==='Error'?e.message:'network or browser';
      progress.textContent='Stopped at '+failure+'. '+(cleanup.some(r=>r.status==='rejected')?
        'Sign-out could not be confirmed.':'Reload to restart.');
    } finally {
      if (form.hidden) first=null;
      submit.disabled=false;
      busy=false;
    }
  }
}
