import {readFile, mkdir, writeFile} from 'node:fs/promises';
const html=await readFile('index.html','utf8');
if(html.includes('lhaiwfdzynssgxmtlytl') || !html.includes('https://fsdusofbpwdrdvgexxyw.supabase.co')) throw Error('TEST host check failed');
await mkdir('.review-preview-assets',{recursive:true});
await writeFile('.review-preview-assets/index.html',html);
await writeFile('.review-preview-assets/_headers','/*\n  X-Robots-Tag: noindex, nofollow\n  Cache-Control: no-store\n');
