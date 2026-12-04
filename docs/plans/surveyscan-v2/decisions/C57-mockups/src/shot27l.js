const {chromium}=require('playwright');
(async()=>{const b=await chromium.launch();const p=await b.newPage({viewport:{width:1600,height:1000},deviceScaleFactor:2});
const e=[];p.on('pageerror',x=>e.push(x.message));
await p.goto('file://'+__dirname+'/27l-klassika-strelki.html');await p.waitForTimeout(300);
for(const [f,i,t] of [['27l-a-navedenie-dostup.png',8,.7],['27l-b-navedenie-wan.png',4,.85],['27l-c-navedenie-vpn.png',5,.85]]){
 const pt=await p.evaluate(([i,t])=>{const el=document.querySelector(`.lk[data-i="${i}"] .ln`);const L=el.getTotalLength();const q=el.getPointAtLength(L*t);const m=el.getScreenCTM();return {x:q.x*m.a+m.e,y:q.y*m.d+m.f}},[i,t]);
 await p.mouse.move(pt.x,pt.y);await p.waitForTimeout(350);await p.screenshot({path:__dirname+'/'+f});}
console.log(e.join('\n')||'ok');await b.close()})();
