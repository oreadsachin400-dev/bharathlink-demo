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
    'window.unit={Views,Supabase,Mail,permanentBlidRow,Store,TrustCard,Identity,App,E2EEBackend};document.addEventListener("DOMContentLoaded",()=>App.init());'))});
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
   const trust={statusOnly:true,releaseState:'SECURITY_HOLD',deviceApprovalEnabled:false,
     activeDeviceCount:0,verifiedSigningDeviceCount:0,pendingEnrollmentCount:0};
   let calls=[],active=false,prior=false;
   const proposal=id(),expiresAt=new Date(Date.now()+50000).toISOString();
   let mismatch=false;B.rpc=async(name,p)=>{
     calls.push(name);
     if(name==='bl20_my_e2ee_trust_status')return trust;
     if(name==='is_my_messaging_device_active')return active;
     if(name==='get_my_pending_messaging_device_enrollments')return [{state:'pending',request_id:challenge,proposed_device_id:proposal}];
     if(name==='get_my_messaging_device_enrollment_status')return [{request_id:prior?id():challenge,state:'pending',expires_at:expiresAt}];
     if(name==='get_my_messaging_device_enrollment_challenge')return [{request_id:challenge,challenge_id:id(),proposed_device_id:mismatch?id():proposal,approval_protocol_version:1,expires_at:expiresAt,proposed_public_key_jwk:a,proposed_signing_public_key_jwk:b}];
     if(name==='request_messaging_device_enrollment')return challenge;
     throw Error('unplanned endpoint');
   };
   await denied(()=>B.activate());
   check(!await B.getLocal(uid)&&!calls.length,'implicit activation');
   const view=Views.linkedDevices();document.body.replaceChildren(view);
   const button=[...view.querySelectorAll('button')].find(b=>b.textContent==='Check E2EE enrollment');button.click();
   for(let i=0;i<50&&button.disabled;i++)await new Promise(r=>setTimeout(r,10));
   check(view.textContent.includes('TEST approval on hold')&&view.textContent.includes('first-device'),'hold UI');
   const publicPart=async(name,uses)=>{
     const pair=await crypto.subtle.generateKey({name,namedCurve:'P-256'},false,uses);
     const {kty,crv,x,y}=await crypto.subtle.exportKey('jwk',pair.publicKey);
     return {kty,crv,x,y};
   };
   const a=await publicPart('ECDH',['deriveBits']),b=await publicPart('ECDSA',['sign','verify']);
   await denied(()=>B.requestDeviceEnrollment(id(),a,b));
   check(!calls.includes('request_messaging_device_enrollment'),'hold blocks submit');
   trust.pendingEnrollmentCount=1;
   check((await B.inspectEnrollment()).includes('Pending approval'),'pending');
   prior=true;await denied(()=>B.inspectEnrollment());
   Object.assign(trust,{statusOnly:false,releaseState:'ENABLED',deviceApprovalEnabled:true,activeDeviceCount:1,verifiedSigningDeviceCount:1,pendingEnrollmentCount:0});
   await denied(()=>B.requestDeviceEnrollment(id(),a,a));
   const response=await B.requestDeviceEnrollment(id(),a,b);
   check(response.canMessage===false&&response.requestId===challenge,'request only');
   await denied(()=>B.activate());
   const local={deviceId:id(),privateKey:{fixture:true},userId:uid};
   await B.putLocal(uid,local);
   await denied(()=>B.activate());
   check((await B.getLocal(uid)).deviceId===local.deviceId,'revocation preserves slot');
   active=true;check((await B.activate()).deviceId===local.deviceId,'active slot');
   prior=false;trust.pendingEnrollmentCount=1;
   check((await B.inspectEnrollment()).includes('Pending approval')&&calls.includes('get_my_messaging_device_enrollment_challenge'),'challenge');
   mismatch=true;await denied(()=>B.inspectEnrollment());
   B.rpc=async()=>{S.clearTestSession();return true};
   await denied(()=>B.activate());
   return true;
 });
 assert(results);assert.deepEqual(faults,[]);assert.equal(attempts,0);
 console.log('PASS hold UI, no implicit activation, blocked submit, pending, wrong request, duplicate keys, request-only, inactive preservation, active reuse, pending challenge, substituted device, logout race');
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message.slice(0,220));process.exitCode=1})
