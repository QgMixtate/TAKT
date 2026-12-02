const {chromium}=require('playwright');
(async()=>{const b=await chromium.launch();const p=await b.newPage({viewport:{width:1600,height:1000},deviceScaleFactor:2});
for(const f of process.argv.slice(2)){await p.goto('file://'+__dirname+'/'+f);await p.waitForTimeout(400);await p.screenshot({path:__dirname+'/'+f.replace('.html','.png')});}
await b.close();})();
