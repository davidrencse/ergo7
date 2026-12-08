const { test } = require('node:test');
const assert = require('node:assert/strict');
const { existsSync } = require('node:fs');
const { mkdtemp, readFile, writeFile, copyFile, rename } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');

const serviceFile = path.join(__dirname, '..', 'service.cjs');
const available = existsSync(serviceFile);
test('the desktop service provides a real executable analysis boundary', () => {
  assert.ok(available, 'desktop/service.cjs is not implemented');
});

if (available) {
  const { Workbench, runProcess, renderReport, resolveAppAsset } = require(serviceFile);
  const root = path.resolve(__dirname, '../..');
  const engine = path.join(root, 'target', 'debug', process.platform === 'win32' ? 'reid.exe' : 'reid');
  const demo = path.join(root, 'desktop', 'resources', 'demo');
  const fixture = async () => new Workbench({ engine, demo, storage: await mkdtemp(path.join(tmpdir(), 'reid-desktop-')) });

  test('unknown or mismatched file capabilities never become engine paths', async () => {
    const workbench = await fixture();
    await assert.rejects(workbench.analyze({ image: '../../outside', developerMode: true }), /select|capability/i);
    const profile = await workbench.admit('profile', path.join(demo, 'profile.json'));
    await assert.rejects(workbench.analyze({ image: profile.id, developerMode: true }), /capability/i);
  });

  test('analysis requires explicit unisolated-execution consent', async () => {
    const workbench = await fixture();
    await assert.rejects(workbench.runDemo({ developerMode: false }), /consent/i);
  });

  test('replacing a selected evidence path cannot redirect its file capability', async () => {
    const workbench = await fixture();
    const selectedPath = path.join(workbench.storage, 'selected.lime');
    await copyFile(path.join(demo, 'memory.lime'), selectedPath);
    const image = await workbench.admit('image', selectedPath);
    const symbols = await workbench.admit('symbols', path.join(demo, 'symbols.json'));
    const profile = await workbench.admit('profile', path.join(demo, 'profile.json'));
    await rename(selectedPath, path.join(workbench.storage, 'original.lime'));
    const changed = Buffer.from(await readFile(path.join(demo, 'memory.lime')));
    const offset = changed.indexOf(Buffer.from('reid-demo'));
    assert.ok(offset >= 0);
    changed.write('evil-demo', offset);
    await writeFile(selectedPath, changed);
    await assert.rejects(workbench.analyze({ image: image.id, symbols: symbols.id, profile: profile.id, developerMode: true }), /selected.*changed|select.*again/i);
    assert.deepEqual(await workbench.history(), []);
  });

  test('a real demo job verifies inventory and reproduces a linked overlap finding', async () => {
    const workbench = await fixture();
    const phases = [];
    workbench.on('progress', event => phases.push(event.phase));
    const result = await workbench.runDemo({ developerMode: true });
    assert.equal(result.inventory.processes.length, 3);
    assert.equal(result.inventory.modules.length, 2);
    assert.equal(result.findings.findings.length, 1);
    assert.equal(result.verification, 'source_and_rules_verified');
    assert.ok(phases.includes('verifying'));
    const reopened = await new Workbench({ engine, demo, storage: workbench.storage }).openCase(result.id);
    assert.equal(reopened.inventory.source_sha256, result.inventory.source_sha256);
    assert.equal(reopened.verification, 'saved_checksums_and_rules_verified');
    const destination = path.join(workbench.storage, 'export.json');
    await workbench.exportCase(result.id, destination, 'inventory');
    await runProcess(engine, ['verify', '--result', destination]);
    await assert.rejects(workbench.exportCase(result.id, destination, 'inventory'), /exist|EEXIST/i);
  });

  test('concurrent analysis cannot race the case writer', async () => {
    const workbench = await fixture();
    const pending = workbench.runDemo({ developerMode: true });
    await assert.rejects(workbench.runDemo({ developerMode: true }), /already|active/i);
    await pending;
  });

  test('accepted cancellation before reconstruction never publishes a completed case', async () => {
    const workbench = await fixture();
    workbench.on('progress', event => { if (event.phase === 'analyzing') assert.equal(workbench.cancel(), true); });
    await assert.rejects(workbench.runDemo({ developerMode: true }), /cancel/i);
    assert.deepEqual(await workbench.history(), []);
  });

  test('case finalization has a commit boundary after which cancellation is unavailable', async () => {
    const workbench = await fixture();
    workbench.on('progress', event => { if (event.phase === 'saving') assert.equal(workbench.cancel(), false); });
    const result = await workbench.runDemo({ developerMode: true });
    assert.equal((await workbench.history())[0].id, result.id);
  });

  test('tampered inventory imports fail before they become result views', async () => {
    const workbench = await fixture();
    const result = await workbench.runDemo({ developerMode: true });
    const source = path.join(workbench.storage, result.id, 'inventory.json');
    const document = JSON.parse(await readFile(source, 'utf8'));
    document.payload.processes[0].name.value = 'changed';
    const changed = path.join(workbench.storage, 'tampered.json');
    await writeFile(changed, JSON.stringify(document));
    const selection = await workbench.admit('inventory', changed);
    await assert.rejects(workbench.importInventory(selection.id), /identity|digest|checksum|changed/i);
  });

  test('child output floods terminate instead of accumulating without a bound', async () => {
    await assert.rejects(runProcess(process.execPath, ['-e', 'process.stdout.write("x".repeat(100000))'], { maxOutput: 1024 }), /output.*limit/i);
  });

  test('subprocess arguments containing shell syntax remain literal data', async () => {
    const argument = 'capture & whoami | unexpected > output';
    const result = await runProcess(process.execPath, ['-e', 'process.stdout.write(JSON.stringify(process.argv[1]))', argument]);
    assert.equal(JSON.parse(result.stdout), argument);
  });

  test('node-limited analysis preserves partial coverage through the desktop pipeline', async () => {
    const workbench = await fixture();
    const result = await workbench.runDemo({ developerMode: true, nodes: 1 });
    assert.equal(result.inventory.coverage.status, 'partial');
    assert.equal(result.inventory.processes.length, 1);
    assert.equal(result.findings.coverage.status, 'partial');
  });

  test('cancellation terminates a blocked subprocess', async () => {
    const controller = new AbortController();
    const pending = runProcess(process.execPath, ['-e', 'setInterval(()=>{},1000)'], { signal: controller.signal });
    controller.abort();
    await assert.rejects(pending, /cancel/i);
  });

  test('HTML reports escape evidence values and never interpret markup', () => {
    const html = renderReport({ name: '<script>alert(1)</script>', inventory: { processes: [{ name: { state: 'known', value: '<img src=x onerror=alert(1)>' } }], modules: [], coverage: { status: 'partial' } }, findings: { findings: [] } });
    assert.ok(!html.includes('<script>'));
    assert.ok(!html.includes('<img src=x'));
    assert.ok(html.includes('&lt;img'));
  });

  test('app origin asset resolution rejects traversal and remote origins', () => {
    const renderer = path.join(root, 'desktop', 'renderer');
    assert.equal(resolveAppAsset('app://reid/index.html', renderer), path.join(renderer, 'index.html'));
    assert.throws(() => resolveAppAsset('app://reid/%2e%2e%2fmain.cjs', renderer), /asset|path/i);
    assert.throws(() => resolveAppAsset('https://example.com/index.html', renderer), /origin/i);
    assert.throws(() => resolveAppAsset('app://other/index.html', renderer), /origin/i);
  });
}
