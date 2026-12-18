import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import assert from 'node:assert/strict';
import {Script,runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
const html=readFileSync(process.argv[2],'utf8'),js=html.split('<script>')[1].split('</script>')[0];
new Script(js);
assert(html.includes('sha256-'+createHash('sha256').update(js.replace(/\r\n?/g,'\n')).digest('base64')));
for(const kind of ['Voice','Video']){
 const src=js.slice(js.indexOf('  e2ee'+kind+'CallChannel(conversationId, peerIdentity='));
 let now=100000, timer,closed=0,stops=0,accept;
 const base='https://fsdusofbpwdrdvgexxyw.supabase.co',id='11111111-1111-4111-8111-111111111111';
 const jwt=(exp,s=id)=>'fixture.'+Buffer.from(JSON.stringify({iss:base+'/auth/v1',aud:'authenticated',role:'authenticated',is_anonymous:false,exp,sub:id,session_id:s})).toString('base64url')+'.fixture';
 const Supabase={accessToken:jwt(105)};
 const {lease,getMedia}=runInNewContext('(()=>{let closed=false,joined=true,callId="test";'+src.slice(src.indexOf('let mediaGeneration='),src.indexOf('let ws=null'))+'return {lease,getMedia}})()',{
   Supabase,CONFIG:{SUPABASE_URL:base},atob,Date:{now:()=>now},setTimeout:f=>timer=f,clearTimeout:()=>timer=null,
   api:{close(){closed++}},navigator:{mediaDevices:{getUserMedia:()=>new Promise(r=>accept=r)}}});
 lease.refresh();assert(timer);
 Supabase.accessToken=jwt(111);now=105001;timer();assert.equal(closed,0);
 const pending=getMedia({});
 now=111000;timer();assert.equal(closed,1);
 accept({getTracks:()=>[{stop(){stops++}}]});
 await assert.rejects(pending,/Call ended/);assert.equal(stops,1);
 Supabase.accessToken=jwt(120);
 await assert.rejects(getMedia({}),/No active call/);
 console.log(kind,'PASS refresh, expiry teardown dispatch, late track stop, no reopening');
}
const {chromium}=createRequire(import.meta.url)('playwright');
const browser=await chromium.launch({executablePath:process.env.CHROME||'/usr/bin/chromium'});
try{
 const page=await browser.newPage({isMobile:true,hasTouch:true});
 await page.route('**/*',r=>r.abort());
 const styles=Array.from(html.matchAll(/<style\b[^>]*>[\s\S]*?<\/style>/gi),m=>m[0]).join('');
 const long='Test'.repeat(25);
 for(const width of [320,393,412]){
 await page.setViewportSize({width,height:852});
 await page.setContent('<meta name="viewport" content="width=device-width,initial-scale=1">'+styles+`
 <div id="app"><div class="screen bl-mail-screen-v54j bl-mail-screen-v54k bl-mail-sticky-v38"><div class="content"><div class="bl-mail-shell">
 <div class="bl-mail-hero"><div class="bl-mail-top"><button class="bl-mail-menu">☰</button><div class="bl-mail-brand"><div><strong>Secure Mailbox</strong></div></div><a class="bl-mail-compose">Compose</a></div>
 <div class="bl-mail-idcard"><div class="bl-mail-idlabel">Your permanent address</div><div class="bl-mail-addressrow"><div class="bl-mail-address">Pending identity verification</div><span class="bl-mail-identity-badge">Not verified</span></div></div></div>
 <div class="bl-mail-results"><div class="bl-mail-list"><div class="bl-mail-row"><span class="bl-mail-avatar">AB</span><span class="bl-mail-copy"><span class="bl-mail-fromline"><span class="bl-mail-from">BharathMail user</span></span><span class="bl-mail-subjectline"><span class="bl-mail-subject">${long}</span><span class="bl-mail-attachment-indicator">📎</span><span class="bl-mail-preview">${long}</span></span></span><span class="bl-mail-meta">18:23</span></div></div></div></div></div></div></div>`);
 const check=async pairs=>page.evaluate(pairs=>{
  const get=k=>document.querySelector('.bl-'+k);
  for(const [a,b] of pairs){
   const x=get(a).getBoundingClientRect(),y=get(b).getBoundingClientRect();
   if(!x.width||!y.width||Math.max(x.right,y.right)>innerWidth+1||Math.min(x.left,y.left)<-1||
     (x.right>y.left+1&&y.right>x.left+1&&x.bottom>y.top+1&&y.bottom>x.top+1))throw Error(a+' '+b+' '+JSON.stringify([x,y]));
  }
 },pairs);
 await check([['mail-brand','mail-compose'],['mail-address','mail-identity-badge'],['mail-subject','mail-preview'],['mail-copy','mail-meta']]);
 await page.evaluate(long=>document.body.innerHTML='<div class="bl-compose-screen"><form class="bl-compose-form"><div class="bl-compose-topbar"><button>←</button><span>New mail</span><button>+</button><button>⋮</button><button class="bl-compose-send">Send</button></div><div class="bl-compose-fields"><div class="bl-compose-line no-action"><span>From</span><div class="bl-compose-from">'+long+'<small>Pending identity verification</small></div></div><div class="bl-compose-line"><span>To</span><input class="bl-compose-input"><button class="bl-compose-recipient-toggle-dark">▼</button></div></div></form></div>',long);
 await check([['compose-send','compose-from'],['compose-input','compose-recipient-toggle-dark']]);
 assert(await page.evaluate(()=>{const el=document.querySelector('.bl-compose-from');return el.scrollWidth<=el.clientWidth+1}));
 await page.evaluate(()=>document.body.innerHTML='<div id="app"><div class="bl-detail-screen"><main class="bl-detail-main"><div class="bl-local-summary" style="display:grid;grid-template-columns:1fr 1fr"><button class="btn btn--ghost bl-summary">✦ Summarize email</button><button class="btn btn--ghost bl-points">Important points</button></div></main></div></div>');
 await check([['summary','points']]);
 assert(await page.evaluate(()=>[...document.querySelectorAll('button')].every(el=>el.scrollWidth<=el.clientWidth+1&&el.scrollHeight<=el.clientHeight+1)));
 console.log(width,'PASS mailbox, compose and summary geometry');
 }
}finally{await browser.close()}
