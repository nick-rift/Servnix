const { chromium } = require('/opt/npm-tools/node_modules/playwright');
(async () => {
  const b = await chromium.launch({ executablePath:'/usr/bin/google-chrome', args:['--no-sandbox'] });
  const p = await b.newPage({ viewport:{width:1100,height:900} });
  await p.goto('http://127.0.0.1:3000/', { waitUntil:'networkidle' });
  await p.waitForTimeout(1500);
  const panel = p.locator('#availabilityPanel');
  await panel.screenshot({ path:'review/availability.png' });
  await b.close();
})().catch(e=>{console.error(e.message);process.exit(1)});
