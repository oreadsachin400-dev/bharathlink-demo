import {readFile, mkdir, writeFile, rm} from 'node:fs/promises';
if(process.env.WORKERS_CI_BRANCH !== 'review/verified-call-evidence-v1') throw Error('Unexpected or missing preview branch');
const html=await readFile('index.html','utf8');
if(html.includes('lhaiwfdzynssgxmtlytl') || !html.includes('https://fsdusofbpwdrdvgexxyw.supabase.co')) throw Error('TEST host check failed');
await rm('.review-preview-assets',{recursive:true,force:true});
await mkdir('.review-preview-assets',{recursive:true});
const registration="const reg=await navigator.serviceWorker.register('./bharatmail-sw.js',{scope:'./'});";
if(html.split(registration).length!==2) throw Error('Unexpected notification registration source');
const previewHtml=html.replace(registration,"throw new Error('Notifications disabled in isolated identity preview');");
await writeFile('.review-preview-assets/index.html',previewHtml);
await writeFile('.review-preview-assets/_headers','/*\n  X-Robots-Tag: noindex, nofollow\n  Cache-Control: no-store\n');

const diagnostic=await readFile('review/calling-auth-diagnostic.html','utf8');
if(!diagnostic.includes('https://fsdusofbpwdrdvgexxyw.supabase.co') || diagnostic.includes('lhaiwfdzynssgxmtlytl')) throw Error('Diagnostic TEST host check failed');
await writeFile('.review-preview-assets/calling-auth-diagnostic.html',diagnostic);

for(const [source,target] of [['review/caller-card-preview.html','caller-card-preview.html'],['review/verified-calling/synthetic-caller-card.mjs','synthetic-caller-card.mjs']]) await writeFile('.review-preview-assets/'+target,await readFile(source));
