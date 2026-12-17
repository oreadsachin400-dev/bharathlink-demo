const fs=require('node:fs'),assert=require('node:assert/strict'),{chromium}=require('playwright');
(async()=>{
 const original=fs.readFileSync('index.html','utf8');
 const browser=await chromium.launch({executablePath:process.env.CHROME||'/usr/bin/chromium',chromiumSandbox:true});
 try{
 const context=await browser.newContext({serviceWorkers:'block',permissions:[],viewport:{width:390,height:844}});
 const page=await context.newPage();
 let instrument=true,attempts=0;
 const faults=[];
 page.on('pageerror',e=>faults.push(e.name));
 await context.route('**/*',r=>{
   if(r.request().isNavigationRequest())return r.fulfill({contentType:'text/html',body:!instrument?original:require('./csp.cjs')(original,original.replace('document.addEventListener(\'DOMContentLoaded\', () => App.init());',
    'window.unit={Views,Supabase,Mail,permanentBlidRow,Store,TrustCard,Identity,App,ROUTES,Router,E2EEBackend};document.addEventListener("DOMContentLoaded",()=>App.init());'))});
   if(r.request().method()==="GET"&&r.request().url().startsWith("https://review.invalid/icons/"))return r.abort()
   if(r.request().url()!=='https://fsdusofbpwdrdvgexxyw.supabase.co/rest/v1/'||r.request().method()!=='GET')attempts++;
   return r.abort()
 });
 await context.routeWebSocket('**/*',s=>{attempts++;s.close()});
 await context.setOffline(true);
 await page.goto('https://review.invalid/');
 await page.waitForSelector('button:visible',{timeout:5000});
 assert.deepEqual(faults,[]);
 const results=await page.evaluate(async()=>{
   const {Views,Supabase:S,Mail,permanentBlidRow,Store}=window.unit;
   const check=(x,s)=>{if(!x)throw Error(s)};
   const id=()=>crypto.randomUUID(),uid=id(),blid=id(),acc=id();
   const token=()=>['test',btoa(JSON.stringify({sub:uid,iss:'https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1',
    role:'authenticated',aud:'authenticated',session_id:id(),is_anonymous:false,exp:Math.floor(Date.now()/1000)+150})), 'test'].join('.');

   const B=window.unit.E2EEBackend,session=token(),challenge=id();
   await S.bindPreviewOwner({user:{id:uid},access_token:session},S._sessionEpoch);
   Mail.refresh=async()=>[];S.setAccessToken(session);S.currentAuthUser=async()=>({id:uid});
   const denied=async f=>{let rejected=false;try{await f()}catch{rejected=true}check(rejected,'expected rejection')};
   const trust={statusOnly:true,releaseState:'SECURITY_HOLD',deviceApprovalEnabled:false,activeDeviceCount:0,verifiedSigningDeviceCount:0,pendingEnrollmentCount:0};

   const {ROUTES,Router}=window.unit;
   const writes=[],reads=[];
   const forbid=what=>()=>{writes.push(what);throw Error(what)};
   for(const method of ['generateKey','exportKey'])Object.defineProperty(crypto.subtle,method,{value:forbid(method)});
   for(const method of ['put','add','clear','delete'])IDBObjectStore.prototype[method]=forbid(method);
   const open=indexedDB.open.bind(indexedDB);
   indexedDB.open=(name,...a)=>{if(name!=='bharathlink-e2ee-v2')return forbid('legacy key access')();return open(name,...a)};
   indexedDB.deleteDatabase=forbid('deleteDatabase');
   S.request=async(path,options={})=>{
     if(path==='/rest/v1/rpc/get_my_direct_conversations_v4')return [];
     if(path.startsWith('/rest/v1/messaging_devices?')&&!options.method)return [];
     if(path==='/rest/v1/rpc/bl20_my_e2ee_trust_status'&&options.method==='POST'){reads.push(path);return trust}
     return forbid('unexpected '+path.split('?')[0])();
   };
   for(const path of ['/e2ee-v2-test','/linked-devices']){
     Router.current=()=>path;
     const route=ROUTES.find(x=>x.re.test(path));
     check(route.stage==='app','auth gate');
     const panel=route.view();document.body.replaceChildren(panel);
     await new Promise(r=>setTimeout(r,60));
     check(!reads.length&&!writes.length,'no automatic registration '+writes.join(','));
     const button=[...panel.querySelectorAll('button')].find(b=>b.textContent==='Check E2EE enrollment');
     check(button&&!panel.textContent.includes('Forget local test device'),'shared UI');
     button.click();
     for(let i=0;i<50&&button.disabled;i++)await new Promise(r=>setTimeout(r,10));
     check(reads.length===1&&panel.textContent.includes('TEST approval on hold.')&&writes.length===0,'read-only hold');
     reads.length=0;
   }
   return true;
 });
 assert(results);assert.deepEqual(faults,[]);assert.equal(attempts,0);
 console.log('PASS legacy and current authenticated routes use same enrollment UI; no registration, key access to legacy store, key generation or writes; hold displayed');
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message.slice(0,220));process.exitCode=1})
