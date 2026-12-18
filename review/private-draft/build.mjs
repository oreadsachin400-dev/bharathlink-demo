import repin from './csp.cjs';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {Script} from 'node:vm';
import {requireSender,outboundFence,guardedDecode,failedRow,receiveFence} from './guards.mjs';
let source=fs.readFileSync(process.argv[2],'utf8');
assert.equal(createHash('sha256').update(source).digest('hex'),'1cebfda12e47423f63ef00662827c66c9bf8d0fb36ef4533067e243c0d4ac6bb');
const key=fs.readFileSync('test-public.txt','utf8').trim();
assert(/^sb_publishable_[A-Za-z0-9_-]{20,120}$/.test(key||''));
const edit=(a,b)=>{assert.equal(source.split(a).length,2,a.slice(0,60));source=source.replace(a,()=>b)};
source=source.replaceAll('lhaiwfdzynssgxmtlytl.supabase.co','fsdusofbpwdrdvgexxyw.supabase.co')
  .replace(/SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_[^']+'/,()=> "SUPABASE_PUBLISHABLE_KEY: '"+key+"'");
edit("setAccessToken(token) { const prev=this.accessToken; this.accessToken",`setAccessToken(token) {
    const sameSession=(a,b)=>{try{const claims=t=>JSON.parse(atob(t.split(".")[1].replaceAll("-","+").replaceAll("_","/")));const x=claims(a),y=claims(b);return x.session_id&&x.session_id===y.session_id&&x.sub&&x.sub===y.sub&&x.iss===y.iss}catch{return false}};
    if(!sameSession(this.accessToken,token)){
    window.dispatchEvent(new Event('bl-owner-change'));
    Mail.remote=[];Mail.refreshPromise=null;Mail.lastRefreshAt=0;Mail.composeSeed=null;Mail.query='';
    E2EEBackend._activatePromise=null;
    }
    const prev=this.accessToken; this.accessToken`);
const helpers=[requireSender,outboundFence,guardedDecode,failedRow,receiveFence].map(x=>x.toString().replaceAll('auth.c9Epoch','auth._sessionEpoch')).join('\n');
edit('function KvRow(label, value)',helpers+'\n'+fs.readFileSync('blid.js','utf8')+'\nfunction KvRow(label, value)');
for(const [anchor,ref] of [["KvRow('Account ID',p.account_id","p.user_id||''"],["KvRow('Account ID', q.account_id","q.user_id||''"],["KvRow('Identity', StatusBadge(sum.status",""],["KvRow('Age status', [Identity.ageLabel(i.ageStatus)",""]]){
  edit(anchor,'permanentBlidRow('+ref+'),\n        '+anchor);
}
edit("const issued = !!(p.permanent_messaging_id && p.permanent_bharatmail_address);","const issued = !!(p.permanent_messaging_id && p.permanent_bharatmail_address && p.permanent_ids_issued_at);");
edit('Permanent IDs were issued server-side from a verified legal identity. Display-name edits do not change them.','These TEST messaging and mail aliases do not prove legal identity or BLID issuance.');
edit('this.refreshPromise=(async()=>{',`const mailToken=Supabase.accessToken,mailOwner=Supabase.authSubject(),mailEpoch=Supabase._sessionEpoch||0;
    const guardMail=()=>{if(!mailOwner||mailToken!==Supabase.accessToken||mailOwner!==Supabase.authSubject()||mailEpoch!==(Supabase._sessionEpoch||0))throw Error('Mailbox session changed')};
    const pending=this.refreshPromise=(async()=>{`);
edit('let externalRows=[];\n','guardMail();let externalRows=[];\n');
edit('this.remote=[...internal,...external];','guardMail();this.remote=[...internal,...external];');
edit('finally(()=>{this.refreshPromise=null;});','finally(()=>{if(this.refreshPromise===pending)this.refreshPromise=null;});');
edit('this._activatePromise=(async()=>{','const task=this._activatePromise=(async()=>{');
edit('finally(()=>{this._activatePromise=null;});','finally(()=>{if(this._activatePromise===task)this._activatePromise=null;});');
edit('if(st===true)return local;', 'if(st===true&&Supabase.authSubject()===me.id)return local;throw Error("Device inactive. Independent approval required.");');
  const start='async receiveV2(conversationId, clearCutoff=null, latestOnly=false, latestLimit=50, beforeCursor=null){';
  edit(start,start+'\n    const c9guard=receiveFence(Supabase,conversationId);');
  edit('rows.push(...arr);\n    // Conversation RPC', 'c9guard(local,arr);rows.push(...arr);\n    // Conversation RPC');
  edit('for(const r of (rows||[])){\n      try{\n        const header={v:2','for(const r of (rows||[])){\n      c9guard(local,[r]);try{\n        const header={v:2');
  edit('    return out;\n  }\n};\n\n', '    c9guard(local);return out;\n  }\n};\n\n');
  edit('const __v7local=await E2EEBackend.getLocal(currentUserId);',
       'const c9id=bound.conversation_id,c9guard=receiveFence(Supabase,c9id);const __v7local=await E2EEBackend.getLocal(currentUserId);c9guard(__v7local);');
  edit('for(const r of __v7raw){','c9guard(__v7local,__v7raw);for(const r of __v7raw){c9guard(__v7local,[r]);');
  edit('received=__v7out.sort','c9guard(__v7local,__v7out);if(bound.conversation_id!==c9id)throw new Error("Chat changed");received=__v7out.sort');
  for(const method of ['deriveWrapKey','deriveUnwrapKey']){
    const start=source.indexOf('  async '+method+'('),end=source.indexOf('\n  },',start);
    assert(start>0&&end>start&&end-start<1200);
    const original=source.slice(start,end);
    const scrub=original.replace('const a=new Uint8Array','let a,b,ikm;try{a=new Uint8Array')
      .replace('const b=new Uint8Array','b=new Uint8Array').replace('const ikm=new Uint8Array','ikm=new Uint8Array');
    assert(scrub.includes('try{a=')&&!scrub.includes('const ikm='));
    edit(original,scrub+'}finally{a?.fill(0);b?.fill(0);ikm?.fill(0);}');
  }
  for(const [method,limit,obj] of [['sendV2','editV2','conv'],['editV2','deleteMessage','message']]){
    const i=source.indexOf('  async '+method+'('),j=source.indexOf('  async '+limit+'(',i);
    assert(i>0&&j>i);
    const original=source.slice(i,j);
    const check='c9send(local,me,'+obj+'.conversation_id);';
    let block=original.replace('{\n','{\n    const c9send=outboundFence(Supabase);\n')
      .replace('const devices=await',check+'const devices=await')
      .replace('const rawKey=crypto.getRandomValues(new Uint8Array(32));',check+'requireSender(devices,local);const rawKey=crypto.getRandomValues(new Uint8Array(32));try{')
      .replace(method==='sendV2'?'__timing.encrypt_wrap_ms':'await this.rpc(\'edit_my_encrypted_message\'',m=>'rawKey.fill(0);'+check+m)
      .replace('try{await this.bindUploadedEncryptedMedia',check+'try{await this.bindUploadedEncryptedMedia')
      .trimEnd();
    assert(block.endsWith('},')&&block.includes('rawKey.fill(0)')&&block.includes('const c9send='));
    edit(original,block.slice(0,-2)+'}finally{rawKey.fill(0);}} ,\n');
  }
  for(const [api,local,out] of [['this','local','out'],['E2EEBackend','__v7local','__v7out']]){
    const begin=source.indexOf("const raw=await crypto.subtle.decrypt({name:'AES-GCM',iv:"+api+".unb64(r.wrap_iv)");
    const last='const decoded='+api+'.dec.decode(pt);';
    const end=source.indexOf(last,begin);
    assert(begin>=0&&end>begin&&end-begin<900);
    const block=source.slice(begin,end+last.length);
    const parts=block.split('\n').map(l=>l.trim().slice(0,-1));
    assert.equal(parts.length,4);
    assert(parts[0].startsWith('const raw=await ')&&parts[2].startsWith('const pt=await '));
    edit(block,'const decoded=await guardedDecode(()=>c9guard('+local+',[r]),()=>'+parts[0].slice(16)+',msgKey=>'+parts[2].slice(15)+',pt=>'+api+'.dec.decode(pt));');
    edit('{'+out+".push({...r,text:'Unable to decrypt this message',decryptOk:false});".trim(), '{'+out+'.push(failedRow(r));');
  }

edit('const __v7local=await E2EEBackend.getLocal(currentUserId);','const __v7local=await E2EEBackend.activate();');
edit('const c9send=outboundFence(Supabase);\n    const __t0=performance.now(), __timing={};',`const c9send=outboundFence(Supabase);
    if(meta?.view_once!=null||meta?.disappearing!=null||meta?.disappearing_control!=null||
       (typeof text==='string'&&text.startsWith('BLMSG1:'))||reply?.view_once||reply?.disappearing)
      throw Error('Protected delivery unavailable on TEST. Message not sent.');
    const __t0=performance.now(), __timing={};`);

// Existing direct WebRTC channels. Cancel late permission results and scheduled reconnects.
for(const [name,next,cleanup] of [['Voice','Video','cleanupMedia'],['Video','Group','cleanup']]){
 const i=source.indexOf('  e2ee'+name+'CallChannel('),j=source.indexOf('  e2ee'+next+'CallChannel(',i);
 assert(i>0&&j>i);
 const old=source.slice(i,j);
 const safe=old.replaceAll('navigator.mediaDevices.getUserMedia(', 'getMedia(').replace('let ws=null',`let mediaGeneration=0;
    const getMedia=async constraints=>{
      const generation=mediaGeneration,id=callId;
      if(closed||!joined||!id||!Supabase.accessToken)throw Error('No active call');
      const stream=await navigator.mediaDevices.getUserMedia(constraints);
      if(closed||!joined||!Supabase.accessToken||generation!==mediaGeneration||id!==callId){
        stream.getTracks().forEach(t=>t.stop());throw Error('Call ended');
      }
      return stream;
    };
    let ws=null`)
  .replace('const '+cleanup+'=()=>{','const '+cleanup+'=()=>{mediaGeneration++;')
  .replace('close(){ActiveCallNavigation.clear(api);',"close(){window.removeEventListener('bl-owner-change',retire);window.removeEventListener('pagehide',retire);ActiveCallNavigation.clear(api);")
  .replace('return api;', "const retire=()=>api.close();window.addEventListener('bl-owner-change',retire);window.addEventListener('pagehide',retire);return api;");
 assert(safe.includes('const retire=')&&safe.includes('mediaGeneration++;')&&safe.includes("removeEventListener('bl-owner-change'")&&safe.includes('getMedia('));
 edit(old,safe);
}

// TEST has no atomic protected-send + gated key-claim contract. Reject
// before media preparation as well as at the transport boundary.
edit("const viewOnceCheck=h('input',{type:'checkbox','aria-label':'Send as view once'});",
     "const viewOnceCheck=h('input',{type:'checkbox',disabled:true,'aria-label':'View once unavailable on TEST'});");
edit('viewOnceCheck.disabled=items.length!==1;if(items.length!==1)viewOnceCheck.checked=false;',
     'viewOnceCheck.disabled=true;viewOnceCheck.checked=false;');
edit('Recipient can open this photo/video only once across their BharathLink devices. Available only for a single selected item.',
     'Unavailable on TEST. Ordinary attachments remain accessible after opening.');
edit('sendBtn.disabled=true;const cap=caption.value.trim();ov.remove();err.textContent=',"if(viewOnceCheck.checked||disappearingTtlSec){err.textContent='Protected delivery unavailable. Nothing uploaded.';return;}sendBtn.disabled=true;const cap=caption.value.trim();ov.remove();err.textContent=");
edit('const uploadEncryptedMedia=async(file,kind)=>{\n',`const uploadEncryptedMedia=async(file,kind)=>{
      if(disappearingTtlSec)throw Error('Protected delivery unavailable. Nothing uploaded.');
`);
const select='const chosen=allRows.filter(m=>selectedIds.has(String(m.message_id))&&!m._deleted&&m.decryptOk&&!m.view_once);';
assert.equal(source.split(select).length,3);
source=source.replaceAll(select,select+"if(chosen.some(m=>m.disappearing||m.disappearing_control))throw Error('Protected selection unavailable.');");
edit('if(!message||message.sender_id!==me.id)',"if(message?.view_once||message?.disappearing||message?.disappearing_control||String(newText).startsWith('BLMSG1:'))throw Error('Protected edit unavailable.');if(!message||message.sender_id!==me.id)");
const from=source.indexOf('    const setDisappearingTimer=async(sec)=>{');
const until=source.indexOf('    };',source.indexOf('    const openDisappearingSheet=()=>{',from));
assert(from>0&&until>from&&until-from<5500);
edit(source.slice(from,until),`    const openDisappearingSheet=()=>{
      closeChatMenu();closeDisappearingSheet();
      Toast.show('Disappearing messages unavailable on TEST. Existing timers are preserved.');
`);
source=source.replaceAll('`⏱ New messages disappear after ${ttlLabel(disappearingTtlSec)}.`',
   "'Existing timer · protected sending unavailable on TEST.'").replaceAll(' · server-protected',' · protection unconfirmed');
edit("ageLabel(a) { return a === 'adult' ? '18+' : 'Under 18'; }",
  "ageLabel(a) { return a==='adult'||a==='18_plus'?'18+':a==='minor'||a==='under_18'?'Under 18':'Not declared'; }");
edit("Identity.ageLabel(i.ageStatus), h('span', { class: 'hint' }, 'Self-declared')",
  "Identity.ageLabel(i.ageStatus), Identity.ageLabel(i.ageStatus)==='Not declared'?null:h('span', { class: 'hint' }, 'Self-declared')");
edit(".idblock__text{flex:1;min-width:0;font-size:1.1875rem;font-weight:700;color:var(--ink);overflow-wrap:break-word;",
     ".idblock__text{flex:1;min-width:0;font-size:1.1875rem;font-weight:700;color:var(--text);overflow-wrap:anywhere;");
edit("const rows = await this.request('/rest/v1/profiles?select=user_id,account_id,",
     "const owner=this.authSubject();if(!owner)throw Error('Sign in again');const rows = await this.request('/rest/v1/profiles?user_id=eq.'+encodeURIComponent(owner)+'&select=user_id,account_id,");
edit("return Array.isArray(rows) ? (rows[0] || null) : null;\n  },\n  async myIdentityIds",
     "if(owner!==this.authSubject()||!Array.isArray(rows)||rows[0]?.user_id!==owner)throw Error('Signed-in profile unavailable');return rows[0];\n  },\n  async myIdentityIds");
edit("onboard: Store.state.ids ? '/onboard/ids'", "onboard: (Supabase.accessToken||Store.state.ids) ? '/onboard/ids'");
source=source.replace('</head>', '<style>.idblock{background:#101b32!important}.idblock .idblock__value .idblock__text{color:#f8fafc!important;-webkit-text-fill-color:#f8fafc!important}.idblock .idblock__label{color:#cbd5e1!important}</style></head>');
edit('  onboardIdentity() {','  onboardIdentity() {if(Supabase.accessToken)return this.onboardIds();');
edit("  onboardIds() {",`  onboardIds() {
    if(Supabase.accessToken){
      const owner=Supabase.authSubject(),epoch=Supabase._sessionEpoch;
      const panel=h('div',{'aria-live':'polite'},'Loading signed-in TEST profile…');
      let stopped=false;
      const stop=()=>{stopped=true;panel.replaceChildren('Reopen your signed-in profile.');
        window.removeEventListener('bl-owner-change',stop);window.removeEventListener('pagehide',stop)};
      window.addEventListener('bl-owner-change',stop);
      window.addEventListener('pagehide',stop);
      const current=()=>!stopped&&owner&&owner===Supabase.authSubject()&&epoch===Supabase._sessionEpoch&&Supabase.accessToken;
      Supabase.myProfile().then(p=>{
        if(!current()||p?.user_id!==owner||!p.account_id||p.account_id!==Store.state.account?.accountId)return stop();
        const mail=p.bharatmail_address||p.bharatmail_id;
        panel.replaceChildren(h('p',{class:'lede'},'These account addresses are separate from your permanent BLID.'),
          permanentBlidRow(owner),
          p.messaging_id?IdBlock('Messaging ID',p.messaging_id,'chat'):'Messaging ID unavailable',
          mail?IdBlock('BharathMail ID',mail,'mail'):'BharathMail ID unavailable',
          Button('Continue to backup setup',{onClick:()=>current()&&Router.go('/onboard/backup')}));
      }).catch(stop);
      return Screen({title:'Your TEST account',children:[panel]});
    }`);
assert(!source.includes('lhaiwfdzynssgxmtlytl'));
new Script(source.split('<script>')[1].split('</script>')[0]);
// This unpublished preview keeps one authenticated owner for its lifetime.
const ownerStart=source.indexOf('  isolateLocalStateForAuthenticatedUser(){');
const ownerEnd=source.indexOf('  async refreshAccessToken()',ownerStart);
assert(ownerStart>0&&ownerEnd>ownerStart);
edit(source.slice(ownerStart,ownerEnd),`  checkPreviewOwner(token){
    const uid=this.authSubject(token);
    if(!uid||localStorage.getItem(this.AUTH_LOCAL_SCOPE_KEY)!==uid)
      throw Error('This preview is reserved for another TEST account. Use a separate private preview.');
  },
  async bindPreviewOwner(data,epoch){
    const uid=this.authSubject(data.access_token);
    if(!uid||data.user?.id!==uid||!navigator.locks)throw Error('Cannot safely isolate this TEST account.');
    await navigator.locks.request('bl-test-preview-owner',()=>{
      if(epoch!==this._sessionEpoch)throw this._sessionChangedError();
      if(localStorage.getItem(this.AUTH_LOCAL_SCOPE_KEY)===null){
        const saved=JSON.parse(localStorage.getItem(CONFIG.STORAGE_KEY)||'null');
        if(!saved||saved.account||saved.profile||saved.ids||saved.mail?.messages?.length||
           Object.keys(saved.messaging?.conversations||{}).length||this.accessToken||this.hasTrustedSession())
          throw Error('Existing local data has no confirmed owner. Use a separate private preview.');
        localStorage.setItem(this.AUTH_LOCAL_SCOPE_KEY,uid);
      }
      this.checkPreviewOwner(data.access_token);
    });
  },
  isolateLocalStateForAuthenticatedUser(){
    this.checkPreviewOwner(this.accessToken);
    return false;
  },
`);
edit('  setAccessToken(token) {','  setAccessToken(token) {if(token)this.checkPreviewOwner(token);');
edit('    this._bumpSessionEpoch();\n    this.setAccessToken(data.access_token);',
     '    await this.bindPreviewOwner(data,epochAtStart);\n    if(epochAtStart!==this._sessionEpoch)throw this._sessionChangedError();\n    this._bumpSessionEpoch();\n    this.setAccessToken(data.access_token);');
edit("Button('Switch account',","Button('Sign out of this TEST account',");
edit("h('label', { for: 'test-email' }, 'Email')","h('label', { for: 'test-email' }, 'Email · Use only your designated TEST account on this preview')");
// Replace only the legacy direct registration path. Existing IndexedDB slots stay intact.
const area=source.indexOf('const E2EEBackend = {');
const between=(a,b,value)=>{
 const i=source.indexOf(a,area),j=source.indexOf(b,i+1);
 assert(i>area&&j>i&&j-i<3600,a);
 edit(source.slice(i,j),value);
};
between('  async activate(){','  async importPub(',fs.readFileSync('enrollment.inc','utf8'));
between("    const activateBtn=Button('Activate this browser as an E2EE device'",'    const hero=',`
    const result=h('div',{'aria-live':'polite'});
    const inspect=Button('Check E2EE enrollment',{onClick:async()=>{
      inspect.disabled=true;result.textContent='Checking…';
      try{
        const check=E2EEBackend.enrollmentFence();
        const info=await E2EEBackend.inspectEnrollment();check();
        if(result.isConnected)result.textContent=info;
      }catch{result.textContent='Enrollment unavailable. No device changes made.'}
      finally{inspect.disabled=false}
    }});
    const refreshBtn=Button('Refresh device list',{variant:'secondary',onClick:renderRows});

`);
between('    const currentWeb=Section(', '    const qrNote=',`    const currentWeb=Section('Secure messaging enrollment',
      h('p',null,'Only an independently approved device may exchange encrypted messages. This check does not create keys or register a device.'),
      h('div',{class:'btn-row'},inspect,refreshBtn),result);
`);
edit('No E2EE device is registered for this account yet. Activate this browser below.',
     'No registered E2EE device. Check enrollment below.');
edit("Button('Activate E2EE on this browser'", "Button('Check registered E2EE device'");
assert(!source.includes("'/rest/v1/messaging_devices',{method:'POST'"));
// Retire the automatic 25519 plumbing test. Do not open or migrate its IndexedDB.
const oldStart=source.indexOf('   5D. E2EE V2 DEVICE REGISTRATION TEST');
const oldEnd=source.indexOf('   5E. ENCRYPTED LOCATION SHARING',oldStart);
assert(oldStart>0&&oldEnd>oldStart&&oldEnd-oldStart<16000);
edit(source.slice(oldStart,oldEnd),'');
between("      Section('E2EE V2 device test',","      Section('App Lock & Chat Lock',",`      Section('Secure messaging enrollment',
        h('p',{class:'hint'},'Check independent device authorization. Existing test keys stay on this browser.'),
        Button('Open E2EE enrollment',{variant:'secondary',onClick:()=>Router.go('/linked-devices')})),
`);
between('  /* ----- E2EE V2 device registration test','  notFound(back)', '');
edit('view: () => Views.e2eeV2Test()', 'view: () => Views.linkedDevices()');
edit("if(Router.current()==='/linked-devices')renderRows();",
     "if(['/linked-devices','/e2ee-v2-test'].includes(Router.current()))renderRows();");
for(const removed of ['register_e2ee_v2_device','E2EEV2DeviceTest','bharathlink-e2ee-v2-device-test','Forget local test device','e2eeV2Test('])
  assert(!source.includes(removed),'legacy registration path survived: '+removed);
import {patch} from './transport.mjs';
source=patch(source,fs.readFileSync('phone.css','utf8'));
import {secureCore} from "./secure-core.mjs";
source=secureCore(source);
import {admission} from "./admission.mjs";
source=admission(source);
import {participants} from "./participant.mjs";
source=participants(source);
source=repin(fs.readFileSync(process.argv[2],"utf8"),source);
fs.writeFileSync(process.argv[3],source);
console.log('PASS exact Netlify source, TEST backend only, inline script parses');
