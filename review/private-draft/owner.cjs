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
    'window.unit={Views,Supabase,Mail,permanentBlidRow,Store,TrustCard,Identity,App};document.addEventListener("DOMContentLoaded",()=>App.init());'))});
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

   let account=uid;
   const other=id();
   const auth=()=>{const jwt=token().split('.');let data=JSON.parse(atob(jwt[1]));data.sub=account;jwt[1]=btoa(JSON.stringify(data));return {user:{id:account},access_token:jwt.join('.'),refresh_token:'fixture'}};
   window.fetch=async()=>new Response(JSON.stringify(auth()),{status:200});
   const login=()=>S.signInWithPassword('synthetic@example.invalid','fixture');
   const deny=async fn=>{let failed=false;try{await fn()}catch{failed=true}check(failed,'must reject')};
   await login();check(S.authSubject()===uid,'first owner');
   Store.update(s=>{s.mail.messages.push({id:'kept'});s.messaging.conversations.local=['kept']});
   const snapshot=JSON.stringify(Store.state),records=Object.entries(localStorage);
   account=other;
   await deny(login);
   await deny(()=>S.setAccessToken(auth().access_token));
   check(S.authSubject()===uid&&JSON.stringify(Store.state)===snapshot,'owner retained');
   check(records.every(([k,v])=>localStorage.getItem(k)===v),'persistent state unchanged');
   S.clearTestSession();
   await deny(login);check(!S.accessToken&&JSON.stringify(Store.state)===snapshot,'after logout');
   account=uid;await login();check(S.authSubject()===uid&&JSON.stringify(Store.state)===snapshot,'owner return');
   return true;
 });
 assert(results);
 await page.reload();await page.waitForTimeout(350);
 assert(await page.evaluate(()=>window.unit.Store.state.mail.messages.some(m=>m.id==='kept')));
 assert.deepEqual(faults,[]);
 console.log('PASS first owner, foreign login and token rejection, retained storage, logout, owner re-entry and reload');
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message.slice(0,210));process.exitCode=1})
