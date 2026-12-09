const {chromium}=require('playwright');const fs=require('fs');const path=require('path');
(async()=>{const b=await chromium.launch();const out=process.argv[2];
const files=fs.readdirSync(__dirname).filter(f=>f.startsWith('F-')&&f.endsWith('.html')).sort();
let p=await b.newPage({viewport:{width:1600,height:1000},deviceScaleFactor:2});
for(const f of files){await p.goto('file://'+path.join(__dirname,f));await p.waitForTimeout(250);await p.screenshot({path:path.join(out,f.slice(2).replace('.html','.png'))});}
p=await b.newPage({viewport:{width:1280,height:800},deviceScaleFactor:2});
for(const f of ['F-07-hosty.html','F-15-trevogi.html','F-23-pred-hosty-podderzhka-vybran.html','F-03-sistemy.html']){await p.goto('file://'+path.join(__dirname,f));await p.addStyleTag({content:'body{width:1280px!important;height:800px!important}'});await p.waitForTimeout(250);await p.screenshot({path:path.join(out,'1280',f.slice(2).replace('.html','-1280.png'))});}
await b.close()})();
