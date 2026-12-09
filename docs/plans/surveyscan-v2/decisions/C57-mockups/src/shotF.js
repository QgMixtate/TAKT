const {chromium}=require('playwright');const fs=require('fs');const path=require('path');
(async()=>{const b=await chromium.launch();const out=process.argv[2];
const files=fs.readdirSync(__dirname).filter(f=>f.startsWith('F-')&&f.endsWith('.html')).sort();
for(const [w,h,dir,suf] of [[1600,1000,'',''],[1280,800,'1280','-1280']]){
 const p=await b.newPage({viewport:{width:w,height:h},deviceScaleFactor:2});
 for(const f of files){await p.goto('file://'+path.join(__dirname,f));if(w===1280)await p.addStyleTag({content:'body{width:1280px!important;height:800px!important}'});await p.waitForTimeout(200);
  await p.screenshot({path:path.join(out,dir,f.slice(2).replace('.html',suf+'.png'))});}
 await p.close()}
await b.close()})();
