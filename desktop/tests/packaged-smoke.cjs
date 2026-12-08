const { spawn } = require('node:child_process');
const fs = require('node:fs/promises');
const path = require('node:path');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { createReadStream } = require('node:fs');
const { extractFile } = require('@electron/asar');
const { chromium } = require('@playwright/test');
const { getCurrentFuseWire, FuseV1Options } = require('@electron/fuses');

async function main() {
  const root = path.resolve(__dirname, '../..');
  const executable = path.join(root, 'dist', 'win-unpacked', 'Reid.exe');
  const archive = path.join(root, 'dist', 'win-unpacked', 'resources', 'app.asar');
  for (const file of ['desktop/main.cjs', 'desktop/preload.cjs', 'desktop/service.cjs', 'desktop/renderer/index.html', 'desktop/renderer/app.js', 'desktop/renderer/styles.css']) {
    assert.deepEqual(extractFile(archive, path.normalize(file)), await fs.readFile(path.join(root, file)), `Packaged source mismatch: ${file}`);
  }
  assert.deepEqual(await fs.readFile(path.join(root, 'dist', 'win-unpacked', 'resources', 'reid', 'engine', 'reid.exe')), await fs.readFile(path.join(root, 'target', 'release', 'reid.exe')));
  const fuses = await getCurrentFuseWire(executable);
  assert.equal(fuses[FuseV1Options.RunAsNode], '0'.charCodeAt(0));
  assert.equal(fuses[FuseV1Options.EnableNodeOptionsEnvironmentVariable], '0'.charCodeAt(0));
  assert.equal(fuses[FuseV1Options.EnableNodeCliInspectArguments], '0'.charCodeAt(0));
  assert.equal(fuses[FuseV1Options.EnableEmbeddedAsarIntegrityValidation], '1'.charCodeAt(0));
  assert.equal(fuses[FuseV1Options.OnlyLoadAppFromAsar], '1'.charCodeAt(0));
  const child = spawn(executable, ['--remote-debugging-port=0'], { cwd: root, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
  let browser;
  try {
    const endpoint = await new Promise((resolve, reject) => {
      let output = '';
      const timer = setTimeout(() => reject(new Error('Packaged application did not expose its smoke-test endpoint.')), 30000);
      child.once('error', error => { clearTimeout(timer); reject(error); });
      child.once('exit', code => { clearTimeout(timer); reject(new Error(`Packaged application exited with status ${code}: ${output}`)); });
      child.stderr.on('data', data => {
        output = (output + data.toString()).slice(-16000);
        const match = output.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (match) { clearTimeout(timer); resolve(match[1]); }
      });
    });
    browser = await chromium.connectOverCDP(endpoint);
    const context = browser.contexts()[0];
    const page = context.pages()[0] || await context.waitForEvent('page');
    await page.getByRole('heading', { name: 'Evidence workspace' }).waitFor();
    await page.getByLabel('Allow unisolated development analysis').check();
    await page.getByRole('button', { name: 'Run training capture' }).click();
    await page.getByRole('heading', { name: 'Training capture', exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'Inspect reid-demo' }).count(), 1);
    await page.getByRole('button', { name: 'Findings', exact: true }).click();
    assert.equal(await page.getByRole('button', { name: 'Inspect Module range overlap' }).count(), 1);
    assert.equal(await page.evaluate(() => typeof window.require), 'undefined');
    const digest = createHash('sha256');
    for await (const chunk of createReadStream(executable)) digest.update(chunk);
    await fs.writeFile(path.join(root, 'artifacts', 'packaged-smoke.json'), JSON.stringify({ executable, executableSha256: digest.digest('hex'), packagedSourceMatches: true, enginePipeline: 'passed', rendererNodeAccess: false, fuses, checkedAt: new Date().toISOString() }, null, 2));
    console.log('Packaged application: startup, real training pipeline, findings, renderer isolation and release fuses passed.');
  } finally {
    if (browser) await browser.close();
    child.kill();
    await new Promise(resolve => child.exitCode === null ? child.once('exit', resolve) : resolve());
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
