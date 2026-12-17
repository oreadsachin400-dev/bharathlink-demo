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

   const {Identity,App}=window.unit;
   await S.bindPreviewOwner({user:{id:uid},access_token:token()},S._sessionEpoch);
   S.setAccessToken(token());
   const wait=()=>new Promise(r=>setTimeout(r,40));
   let row={user_id:uid,account_id:acc,messaging_id:'alice.test',bharatmail_address:'alice@example.invalid',age_status:'unknown'};
   let linked=false, calls=[];
   S.request=async(path,opt)=>{
     calls.push(path);
     if(path.startsWith('/rest/v1/profiles?user_id=eq.'+uid+'&'))return [row];
     if(path==='/rest/v1/rpc/blid_test_profile_v2'&&opt.method==='POST')return {status:linked?'SYNTHETIC_TEST_ONLY':'NOT_AVAILABLE',blid:linked?blid:null,identity_verified:false,environment:'TEST'};
     throw Error('Unexpected endpoint');
   };
   Store.state.account={accountId:acc,mobile:''};Store.state.profile={ageStatus:'unknown'};Store.state.ids=null;
   check(App.defaultRoute()==='/onboard/ids','route');
   const panel=Views.onboardIds();document.body.replaceChildren(panel);await wait();
   check(panel.textContent.includes('originally linked')&&!panel.textContent.includes('Provisional')&&!Store.state.ids,'unlinked');
   const ids=[...panel.querySelectorAll('.idblock__text')];
   check(ids.length===2&&ids[0].textContent===row.messaging_id&&ids[1].textContent===row.bharatmail_address,'aliases');
   const lum=c=>c.match(/\d+/g).slice(0,3).reduce((a,v,i)=>{let x=v/255;return a+[.2126,.7152,.0722][i]*(x<=.04045?x/12.92:((x+.055)/1.055)**2.4)},0);
   const ratios=ids.map(el=>(lum(getComputedStyle(el).color)+.05)/(lum(getComputedStyle(el.closest('.idblock')).backgroundColor)+.05));
   check(ids.every(el=>el.getBoundingClientRect().width>0)&&Math.min(...ratios)>=4.5,'contrast '+ratios);
   check(Identity.ageLabel('unknown')==='Not declared'&&Identity.ageLabel('minor')==='Under 18'&&Identity.ageLabel('adult')==='18+','age');
   linked=true;
   for(let n=0;n<2;n++){
    S.setAccessToken(token());const next=Views.onboardIds();await wait();
    check(next.textContent.includes(blid)&&next.textContent.includes('Synthetic TEST'),'linked');
   }
   check(!panel.textContent.includes(row.messaging_id),'stale');
   row={...row,user_id:id()};let rejected=false;try{await S.myProfile()}catch{rejected=true}
   check(rejected,'foreign');
   return Math.min(...ratios);
 });
 assert.deepEqual(faults,[]);assert.equal(attempts,0);
 console.log('PASS scoped profile, foreign rejection, linked/unlinked routing, synthetic continuity, age, owner change, readable IDs contrast',results);
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message.slice(0,180));process.exitCode=1})
