// node check-webkit.cjs index.html. Only load styles and local layout fixtures.
const {webkit}=require('playwright'), fs=require('node:fs'), assert=require('node:assert/strict');
const html=fs.readFileSync(process.argv[2],'utf8');
const styles=html.match(/<style\b[^>]*>[\s\S]*?<\/style>/gi).join('');
const nav=['Home','Calls','Chats','Mail','Pay','Profile'].map(t=>'<a><span class="bl-nav-iconwrap">◆</span><span class="bl-nav-label">'+t+'</span></a>').join('');
const body=`<div id="app"><div class="screen bl-mail-sticky-v38 bl-mail-screen-v54j bl-mail-screen-v54k">
<main class="content" id="main"><div class="bl-mail-shell">
<div class="bl-mail-tools"><input class="bl-mail-search"><div class="bl-mail-toolrow"><div class="bl-mail-sync">Mailbox connected</div><button class="bl-mail-notify">🔔 Notifications</button><button class="bl-mail-notify">Check Push</button></div></div>
<div class="bl-mail-results"><div class="bl-mail-list"><div class="bl-mail-row is-unread"><span class="bl-mail-avatar">BL</span>
<span class="bl-mail-copy"><span class="bl-mail-fromline"><span class="bl-mail-unread-dot"></span><span class="bl-mail-from">BharathLink (on this device)</span></span><span class="bl-mail-subjectline"><span class="bl-mail-subject">Your BharathMail ID is ready</span></span></span>
<span class="bl-mail-meta"><span class="bl-mail-time">Yesterday, 11:59 pm</span><button class="bl-mail-star-btn">☆</button></span>
</div></div></div></div></main><nav class="bottomnav">${nav}</nav></div></div>`;
(async()=>{
 const browser=await webkit.launch(process.env.WK_BIN?{executablePath:process.env.WK_BIN}:{});
 try{
 console.log('WebKit',browser.version());
 const page=await browser.newPage({isMobile:true,hasTouch:true,deviceScaleFactor:3});
 await page.route('**/*',r=>r.abort());
 const failures=[];
 for(const width of [402,393,375,320]){
  await page.setViewportSize({width,height:874});
  for(const inset of [0,24]){
   const css=styles.replaceAll('env(safe-area-inset-left)',inset+'px').replaceAll('env(safe-area-inset-left,0px)',inset+'px');
   await page.setContent('<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">'+css+body);
   const errors=await page.evaluate(({width,inset})=>{
    const errors=[],el=q=>document.querySelector(q),rect=q=>el(q).getBoundingClientRect();
    if(innerWidth!==width||document.documentElement.scrollWidth>width)errors.push('page width');
    const time=rect('.bl-mail-time');
    if(time.left<rect('.bl-mail-from').right+2||time.left<rect('.bl-mail-meta').left-1)errors.push('time intrusion');
    for(const sel of ['.bl-mail-time','.bl-mail-sync','.bottomnav a','.bl-nav-label']){
     const e=el(sel),r=rect(sel);
     if(r.left<inset||r.right>width||!r.width||e.scrollWidth>e.clientWidth+1||e.scrollHeight>e.clientHeight+1)errors.push(sel);
    }
    if(rect('.bl-mail-sync').left<rect('.bl-mail-shell').left)errors.push('status clipped');
    if(rect('.bottomnav a:last-child').right>width)errors.push('nav overflow');
    return errors;
   },{width,inset});
   console.log(width,inset,errors.length?errors.join(','):'PASS');
   failures.push(...errors);
  }
 }
 assert.equal(failures.length,0);
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1});
