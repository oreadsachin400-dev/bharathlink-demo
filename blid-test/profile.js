// Included in the existing app closure only in the isolated TEST build.
let clearBlid = () => {};
const resetBindings = new Set();
function blidPanel() {
  const bindings = bindingPanel();
  resetBindings.add(bindings.reset);
  Lifecycle.add(()=>resetBindings.delete(bindings.reset));
  const status = h('p', {role:'status', style:'overflow-wrap:anywhere'},
    'Sign in with a TEST account to check your mapping.');
  const check = Button('Check my TEST BLID', {variant:'secondary', onClick:load});
  const panel = Section('BLID · Synthetic TEST only', status, check,
    h('p', {class:'hint'}, 'No legal identity verification. OTP proves number control only. A new phone owner never inherits a BLID.'),bindings.box);
  let generation = 0, timer;
  function clear() {
    generation++;
    clearTimeout(timer);
    status.textContent = 'Check again to view your TEST mapping.';
    check.disabled = false;
  }
  async function load() {
    clearBlid();
    clearBlid = clear;
    const current = ++generation;
    const token = Supabase.accessToken;
    if (!token) {
      status.textContent = 'Sign in with a TEST account first.';
      return;
    }
    check.disabled = true;
    status.textContent = 'Checking your account…';
    try {
      const part = token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/');
      const {exp,iss,sub} = JSON.parse(atob(part));
      const base = 'https://fsdusofbpwdrdvgexxyw.supabase.co';
      if (CONFIG.SUPABASE_URL !== base || !sub || iss !== base+'/auth/v1' ||
          !Number.isSafeInteger(exp) || exp*1000 <= Date.now()) throw Error();
      const data = await Supabase.request('/rest/v1/rpc/blid_test_profile_v2', {
        method:'POST', body:'{}', cache:'no-store', redirect:'error',
        signal:AbortSignal.timeout(10000)
      }, false);
      if (current !== generation || !panel.isConnected || document.hidden ||
          token !== Supabase.accessToken || exp*1000 <= Date.now()) throw Error();
      if (data?.environment !== 'TEST' || data.identity_verified !== false) throw Error();
      if (data.status === 'NOT_AVAILABLE' && data.blid === null) {
        status.textContent = 'No mapping available for this session.';
      } else if (data.status === 'SYNTHETIC_TEST_ONLY' && typeof data.blid === 'string' &&
          /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(data.blid)) {
        status.textContent = 'Synthetic TEST BLID · '+data.blid;
        timer = setTimeout(clear, Math.min(30000, exp*1000-Date.now()));
      } else throw Error();
    } catch {
      if (current === generation) status.textContent = 'BLID unavailable. Check your TEST session and retry.';
    } finally {
      if (current === generation) check.disabled = false;
    }
  }
  return panel;
}
document.addEventListener('visibilitychange', () => { if (document.hidden) clearBlid(); });
window.addEventListener('pagehide', () => clearBlid());
window.addEventListener('hashchange', () => clearBlid());

window.addEventListener('pagehide',()=>resetBindings.forEach(reset=>reset()));
