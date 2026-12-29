const { chromium } = require('/opt/npm-tools/node_modules/playwright');
(async () => {
  const url = 'file://' + process.cwd() + '/review/index.html';
  const b = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
  // Desktop: Firewall-Sektion (6+7) klippen
  let p = await b.newPage({ viewport:{width:1366,height:900} });
  await p.goto(url, { waitUntil:'networkidle' });
  const sec = p.locator('.fw-inventory-panel').first();
  await sec.screenshot({ path:'review/fw-desktop.png' });
  await p.close();
  // Phone: ganze fw-Sektion
  p = await b.newPage({ viewport:{width:390,height:844} });
  await p.goto(url, { waitUntil:'networkidle' });
  await p.locator('.fw-inventory-panel').first().screenshot({ path:'review/fw-phone.png' });
  await p.close();
  await b.close();
})().catch(e=>{console.error(e);process.exit(1)});
