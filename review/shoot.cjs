const { chromium } = require('/opt/npm-tools/node_modules/playwright');
(async () => {
  const url = 'file://' + process.cwd() + '/review/index.html';
  const sizes = [['1920x1080',1920,1080],['1366x768',1366,768],['tablet-834',834,1112],['phone-390',390,844]];
  const b = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
  for (const [name,w,h] of sizes) {
    const p = await b.newPage({ viewport:{width:w,height:h}, deviceScaleFactor:1 });
    await p.goto(url, { waitUntil:'networkidle' });
    await p.screenshot({ path:`review/shot-${name}.png`, fullPage:true });
    console.log('ok', name);
    await p.close();
  }
  await b.close();
})().catch(e=>{console.error(e);process.exit(1)});
