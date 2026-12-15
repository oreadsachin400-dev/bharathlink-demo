import {readFileSync, mkdirSync, writeFileSync} from 'node:fs';
import {Script} from 'node:vm';
import assert from 'node:assert/strict';
const read = name => readFileSync(new URL(name, import.meta.url),'utf8');
const ref = 'fsdusofbpwdrdvgexxyw';
const key = 'sb_publishable_BMNUqIpIRRyjF2vutvi__w_3BGQQQ7Z';
let html = read('../index.html');
function inject(anchor, replacement) {
  assert.equal(html.split(anchor).length, 2, 'Unexpected app source around '+anchor);
  html = html.replace(anchor, () => replacement);
}
inject('</head>', '<style>'+read('guided.css')+'</style></head>');
const original = html.match(/SUPABASE_URL: 'https:\/\/([a-z]{20})\.supabase\.co'/)[1];
html = html.replaceAll(original,ref)
  .replace(/SUPABASE_PUBLISHABLE_KEY: '[^']+'/, "SUPABASE_PUBLISHABLE_KEY: '"+key+"'")
  .replaceAll('bharathlink.phase1b.test_', 'blid.test.v2.')
  .replaceAll('bharathlink.phase1a.v2.state','blid.test.v2.state');
inject("async health() {\n    const res = await fetch(`${CONFIG.SUPABASE_URL}/rest/v1/`",
  "async health() {\n    const res = await fetch(`${CONFIG.SUPABASE_URL}/auth/v1/health`");
inject("document.addEventListener('DOMContentLoaded', () => App.init());",
  read('guided.js')+"\ndocument.addEventListener('DOMContentLoaded', () => location.pathname === '/check' ? guidedBlid() : location.hash === '#/blid-check' ? guidedBlid() : App.init());");
inject('const Supabase = {', read('bindings.js')+'\n'+read('profile.js')+'\nconst Supabase = {');
inject('setAccessToken(token) {', 'setAccessToken(token) { clearBlid(); resetBindings.forEach(reset=>reset());');
inject('this.accessToken = data.access_token;', 'this.setAccessToken(data.access_token);');
// Keep profile reads free of the legacy display-name auto-publish step.
const start = html.indexOf('    // Display name is self-declared', html.indexOf('async syncMyProfile()'));
const end = html.indexOf('    if (p) this.applyProfileToStore(p);', start);
assert(start > 0 && end > start && end-start < 1200);
html = html.slice(0,start)+html.slice(end);
inject("Button('Sign out test session', { variant: 'secondary', onClick: () => {",
  "Button('Sign out test session', { variant: 'secondary', onClick: async () => {");
inject(`          Supabase.clearTestSession();
          status.replaceChildren(Notice('info', 'Test session cleared. Sign in again to confirm the saved profile persists.'));`,
  `          const pending = Supabase.request('/auth/v1/logout?scope=local', {
            method:'POST', redirect:'error', signal:AbortSignal.timeout(10000)
          }, false);
          Supabase.clearTestSession();
          status.replaceChildren(Notice('info', 'Signing out…'));
          try {
            await pending;
            if (!Supabase.accessToken) status.replaceChildren(Notice('info', 'TEST session signed out.'));
          } catch {
            if (!Supabase.accessToken) status.replaceChildren(Notice('warn', 'Cleared locally. Server sign-out could not be confirmed.'));
          }`);
// Scope the existing profile read to the current signed-in subject as well as RLS.
inject("    const rows = await this.request('/rest/v1/profiles?select=",
  "    const subject = this.authSubject(); if (!subject) throw Error('Missing TEST subject');\n    const rows = await this.request('/rest/v1/profiles?user_id=eq.'+encodeURIComponent(subject)+'&select=");
inject("    return Array.isArray(rows) ? (rows[0] || null) : null;\n  },\n  async myIdentityIds()",
  "    return Array.isArray(rows) && rows[0]?.user_id === subject && subject === this.authSubject() ? rows[0] : null;\n  },\n  async myIdentityIds()");
inject('        profileBox,','        profileBox, blidPanel(),');
inject("      Section('Permanent Identity IDs',", "      blidPanel(),\n      Section('Permanent Identity IDs',");
inject("    Lifecycle.run();\n    const path = Router.current()", "    clearBlid(); Lifecycle.run();\n    const path = Router.current()");
inject('<div id="app"></div>', '<div style="background:#572900;color:white;text-align:center">BharathLink TEST · Synthetic identities only</div><div id="app"></div>');
assert.deepEqual([...new Set(html.match(/[a-z]{20}\.supabase\.co/g))],[ref+'.supabase.co']);
assert.deepEqual(html.match(/sb_publishable_[\w-]+/g),[key]);
assert(!/sb_secret_[a-z0-9_-]+/i.test(html));
for (const match of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) new Script(match[1]);
const dir = new URL('./dist/',import.meta.url);
mkdirSync(dir,{recursive:true});
writeFileSync(new URL('index.html',dir),html);
const mobile = read('phase1b.html').replace('__TEST_PUBLISHABLE__',key);
assert.deepEqual([...new Set(mobile.match(/[a-z]{20}\.supabase\.co/g))],[ref+'.supabase.co']);
new Script(mobile.match(/<script>([\s\S]*?)<\/script>/)[1]);
writeFileSync(new URL('phase1b.html',dir),mobile);
const devices = read('phase1c.html').replace('__TEST_PUBLISHABLE__',key);
assert.deepEqual([...new Set(devices.match(/[a-z]{20}\.supabase\.co/g))],[ref+'.supabase.co']);
new Script(devices.match(/<script>([\s\S]*?)<\/script>/)[1]);
writeFileSync(new URL('phase1c.html',dir),devices);
const {createHash}=await import('node:crypto');
const qr=read('vendor/qrcode.js');
assert.equal(createHash('sha256').update(qr).digest('hex'),'79ec86f82856005b1c887905cfccfcfbec3821ca61c7fd5a952faa5f778f791c');
const sim=read('phase1d.html').replace('__QR_LOCAL__',()=>qr).replace('__TEST_PUBLISHABLE__',key);
assert.deepEqual([...new Set(sim.match(/[a-z]{20}\.supabase\.co/g))],[ref+'.supabase.co']);
for(const script of sim.matchAll(/<script>([\s\S]*?)<\/script>/g))new Script(script[1]);
writeFileSync(new URL('phase1d.html',dir),sim);
const call=read('phase2a.html').replace('__TEST_PUBLISHABLE__',key)
 .replace('__POLICY__',()=>read('caller-label.mjs').replace('export function','function'))
 .replace('__ACTIVE__','false');
assert.deepEqual([...new Set(call.match(/[a-z]{20}\.supabase\.co/g))],[ref+'.supabase.co']);
new Script(call.match(/<script>([\s\S]*?)<\/script>/)[1]);
writeFileSync(new URL('phase2a.html',dir),call);
