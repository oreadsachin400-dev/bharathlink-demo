import {readFile, mkdir, writeFile, rm} from 'node:fs/promises';
if(process.env.WORKERS_CI_BRANCH !== 'review/verified-call-evidence-v1') throw Error('Unexpected or missing preview branch');
const html=await readFile('index.html','utf8');
if(html.includes('lhaiwfdzynssgxmtlytl') || !html.includes('https://fsdusofbpwdrdvgexxyw.supabase.co')) throw Error('TEST host check failed');
await rm('.review-preview-assets',{recursive:true,force:true});
await mkdir('.review-preview-assets',{recursive:true});
await writeFile('.review-preview-assets/index.html',html);
await writeFile('.review-preview-assets/_headers','/*\n  X-Robots-Tag: noindex, nofollow\n  Cache-Control: no-store\n');
