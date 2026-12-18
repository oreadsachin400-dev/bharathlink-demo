const {webkit}=require('playwright'),fs=require('node:fs');
const html=fs.readFileSync(process.argv[2],'utf8');
const fixture=require('./csp.cjs')(html,html.replace("document.addEventListener('DOMContentLoaded', () => App.init());",`
window.draw=name=>{
 Store.init();
 const s=Store.state;
 s.profile={displayName:'Test',ageStatus:'unknown'};
 s.account={accountId:'test',mobile:''};s.ids={mailId:'test',messagingId:'test'};
 document.querySelector('#app').replaceChildren(Views[name]());
};`));
(async()=>{
 const browser=await webkit.launch(process.env.WK_BIN?{executablePath:process.env.WK_BIN}:{});
 try{
 const page=await browser.newPage({isMobile:true,hasTouch:true,deviceScaleFactor:3,serviceWorkers:'block',viewport:{width:402,height:874}});
 let inset=0,failed=0;
 await page.route('**/*',r=>r.request().url()==='https://layout.invalid/'?r.fulfill({contentType:'text/html',body:fixture.replace(/env\(safe-area-inset-right(?:,0px)?\)/g,inset+'px')}):r.abort());
 await page.routeWebSocket('**/*',s=>s.close());
 for(const [width,right] of [[402,0],[320,0],[402,24],[375,0],[393,0],[320,24]]){
 inset=right;
 await page.setViewportSize({width,height:874});
 for(const name of ['mail','home','calls','chats','pay','identity','testLogin']){
 await page.goto('https://layout.invalid/');
 const out=await page.evaluate(name=>{
 draw(name);
 const v=visualViewport, root=document.documentElement;
 const info=[innerWidth,root.clientWidth,root.scrollWidth,v.width,v.scale,v.offsetLeft];
 const rect=e=>[e.getBoundingClientRect().left,e.getBoundingClientRect().right,e.scrollWidth-e.clientWidth].map(Math.round);
 const q=s=>document.querySelector(s);
 const boxes=['#app','.screen','.content','.topbar','.bottomnav','.bottomnav a:last-child','.bl-mail-compose','.bl-mail-notify:last-child','.bl-gentry:last-child'].map(s=>q(s)?rect(q(s)):null);
 const fonts=[...document.querySelectorAll('input,textarea,select')].filter(e=>e.offsetWidth).map(e=>[e.className,getComputedStyle(e).fontSize]);
 return {info,boxes,fonts};
 },name);
 const errors=[];
 if(out.info.some((x,i)=>x!==[width,width,width,width,1,0][i]))errors.push('viewport');
 if(out.boxes.slice(0,5).some(x=>x&&(x[0]<0||x[1]>width||x[2]>1)))errors.push('overflow');
 if(name!=='testLogin'&&!out.boxes[5])errors.push('nav missing');
 if(name==='mail'&&out.boxes.slice(6).includes(null))errors.push('control missing');
 if(out.boxes.slice(5).some(x=>x&&(x[0]<0||x[1]>width-right)))errors.push('edge');
 if(out.fonts.some(x=>parseFloat(x[1])<16))errors.push('focus');
 if(errors.length){failed++;console.log(width,right,name,errors,JSON.stringify(out))}
 
 }
 }
 console.log("WebKit",browser.version(),"failed",failed);if(failed)process.exitCode=1;
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1});
