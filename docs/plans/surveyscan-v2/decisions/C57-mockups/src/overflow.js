const {chromium}=require('playwright');const fs=require('fs');const path=require('path');
(async()=>{const b=await chromium.launch();
for(const [w,h] of [[1600,1000],[1280,800]]){const p=await b.newPage({viewport:{width:w,height:h}});
for(const f of fs.readdirSync(__dirname).filter(f=>f.startsWith('F-')).sort()){await p.goto('file://'+path.join(__dirname,f));
 if(w===1280) await p.addStyleTag({content:'body{width:1280px!important;height:800px!important}'});
 const r=await p.evaluate(()=>{const out=[];const els=[...document.querySelectorAll('.main *')].filter(e=>e.children.length===0&&e.textContent.trim());
  for(const e of els){const box=e.getBoundingClientRect();if(!box.width)continue;if(e.closest('td')&&getComputedStyle(e.closest('td')).textOverflow==='ellipsis')continue;
   let a=e.parentElement;while(a&&!['TD','TH','DIV','SECTION','LI'].includes(a.tagName))a=a.parentElement;
   for(let c=e.parentElement;c&&c!==document.body;c=c.parentElement){const cs=getComputedStyle(c);if(['hidden','auto','scroll'].includes(cs.overflowX)||c.classList.contains('side-r')||c.classList.contains('content')){const cb=c.getBoundingClientRect();if(box.right>cb.right+1.5||box.left<cb.left-1.5)out.push(e.textContent.trim().slice(0,30)+' | '+(c.className||c.tagName));break}}
   if(e.scrollWidth>e.clientWidth+2&&getComputedStyle(e).overflow!=='visible')out.push('clip:'+e.textContent.trim().slice(0,30));}
  return [...new Set(out)].slice(0,8)});
 if(r.length)console.log(w,f,JSON.stringify(r));}
await p.close()}await b.close()})();
