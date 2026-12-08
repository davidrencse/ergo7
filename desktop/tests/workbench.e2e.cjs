const { test, expect, _electron: electron } = require('@playwright/test');
const { mkdtemp, readFile, writeFile } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
let application;
let page;
let storage;

test.beforeEach(async () => {
  storage = await mkdtemp(path.join(tmpdir(), 'reid-ui-'));
  application = await electron.launch({ args: [root], cwd: root, env: { ...process.env, REID_DATA_DIR: storage }, timeout: 30000 });
  page = await application.firstWindow();
  await expect(page.getByRole('heading', { name: 'Evidence workspace' })).toBeVisible();
});

test.afterEach(async () => { await application?.close(); });

test('an analyst runs the real engine and explores, exports and reopens the case', async () => {
  await expect(page.getByRole('button', { name: 'Run training capture' })).toBeDisabled();
  await page.getByLabel('Allow unisolated development analysis').check();
  await page.getByRole('button', { name: 'Run training capture' }).click();
  await expect(page.getByRole('heading', { name: 'Training capture', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Inspect reid-demo' })).toBeVisible();
  await page.getByRole('searchbox', { name: 'Search results' }).fill('reid-demo');
  await expect(page.locator('#result-body tr')).toHaveCount(1);
  await page.getByRole('button', { name: 'Inspect reid-demo' }).click();
  await expect(page.getByRole('heading', { name: 'reid-demo', exact: true })).toBeVisible();
  await expect(page.locator('#inspector').getByText('0xffff800000400100', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Modules', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Inspect reid_alpha' })).toBeVisible();
  await page.getByRole('button', { name: 'Findings', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Inspect Module range overlap' })).toBeVisible();
  await page.getByRole('button', { name: 'Inspect Module range overlap' }).click();
  await expect(page.getByText('0xffff800000501000', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Capture', exact: true }).click();
  await expect(page.getByText('Uncompressed LiME v1', { exact: true })).toBeVisible();
  const report = path.join(storage, 'analyst-report.html');
  await application.evaluate(({ dialog }, file) => { dialog.showSaveDialog = async () => ({ canceled: false, filePath: file }); }, report);
  await page.getByRole('button', { name: 'Export report' }).click();
  await expect(page.getByRole('status')).toContainText('Report exported');
  expect(await readFile(report, 'utf8')).toContain('reid-demo');
  await page.getByRole('button', { name: 'Processes', exact: true }).click();
  await page.getByRole('button', { name: 'Inspect reid-demo' }).click();
  await page.screenshot({ path: path.join(root, 'artifacts', 'desktop-workspace.png') });
  await page.getByRole('button', { name: 'New analysis', exact: true }).click();
  await page.getByRole('button', { name: /Open saved case Training capture/ }).click();
  await expect(page.getByRole('heading', { name: 'Training capture', exact: true })).toBeVisible();
  await expect(page.getByText('Saved checksums and rules verified', { exact: true })).toBeVisible();
});

test('native file selection runs a user-selected capture with matching inputs', async () => {
  const demo = path.join(root, 'desktop', 'resources', 'demo');
  for (const [label, file] of [['Choose memory image', 'memory.lime'], ['Choose symbols', 'symbols.json'], ['Choose profile', 'profile.json']]) {
    await application.evaluate(({ dialog }, selected) => { dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [selected] }); }, path.join(demo, file));
    await page.getByRole('button', { name: label, exact: true }).click();
  }
  await page.getByLabel('Case name').fill('Selected evidence');
  await page.getByLabel('Allow unisolated development analysis').check();
  await page.getByRole('button', { name: 'Start analysis', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Selected evidence', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Inspect reid-demo' })).toBeVisible();
});

test('the sandboxed renderer cannot access Node, remote content or arbitrary file capabilities', async () => {
  expect(await page.evaluate(() => typeof window.require)).toBe('undefined');
  expect(await page.evaluate(() => typeof window.process)).toBe('undefined');
  expect(await page.evaluate(() => fetch('https://example.com').then(() => false, () => true))).toBe(true);
  const outcome = await page.evaluate(() => window.reid.analyze({ image: '../../secret', developerMode: true }));
  expect(outcome.ok).toBe(false);
  expect(outcome.error).toMatch(/select|capability/i);
  await page.setViewportSize({ width: 1024, height: 768 });
  await expect(page.getByRole('button', { name: 'Run training capture' })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: path.join(root, 'artifacts', 'desktop-compact.png') });
});

test('a malformed saved inventory shows a recoverable error without replacing the workspace', async () => {
  const bad = path.join(storage, 'bad-inventory.json');
  await writeFile(bad, '{"export_schema":"wrong"}');
  await application.evaluate(({ dialog }, file) => { dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [file] }); }, bad);
  await page.getByRole('button', { name: 'Open inventory', exact: true }).click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Evidence workspace' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Run training capture' })).toBeVisible();
});

test('keyboard skip navigation preserves the trusted analysis bridge', async () => {
  const skip = page.getByRole('link', { name: 'Skip to workspace' });
  await skip.focus();
  await skip.press('Enter');
  await expect(page.locator('#main')).toBeFocused();
  const outcome = await page.evaluate(() => window.reid.initialize());
  expect(outcome.ok).toBe(true);
  expect(outcome.value.engine).toContain('reid');
});

test('the workspace uses black monochrome surfaces and controls', async () => {
  const colors = await page.evaluate(() => {
    const context = document.createElement('canvas').getContext('2d');
    return ['body', '.sidebar', '.brand svg', '.button.primary', '.consent strong'].map(selector => {
      const element = document.querySelector(selector);
      const style = getComputedStyle(element);
      context.fillStyle = selector === '.brand svg' || selector === '.consent strong' ? style.color : style.backgroundColor;
      context.fillRect(0, 0, 1, 1);
      return Array.from(context.getImageData(0, 0, 1, 1).data).slice(0, 3);
    });
  });
  for (const color of colors) expect(Math.max(...color) - Math.min(...color)).toBeLessThanOrEqual(1);
  expect(Math.max(...colors[0])).toBeLessThanOrEqual(12);
});

test('compact windows surface development consent and the training action without scrolling', async () => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await expect(page.getByLabel('Allow unisolated development analysis')).toBeInViewport();
  await expect(page.getByRole('button', { name: 'Run training capture' })).toBeInViewport();
  await page.getByLabel('Allow unisolated development analysis').check();
  await page.getByLabel('Allow unisolated development analysis').press('Tab');
  await expect(page.getByRole('button', { name: 'Run training capture' })).toBeFocused();
});

test('completed analysis and row inspection move focus to named content', async () => {
  await page.getByLabel('Allow unisolated development analysis').check();
  await page.getByRole('button', { name: 'Run training capture' }).click();
  await expect(page.getByRole('heading', { name: 'Training capture', exact: true })).toBeFocused();
  await page.getByRole('button', { name: 'Inspect reid-demo' }).click();
  await expect(page.locator('#inspector').getByRole('heading', { name: 'reid-demo', exact: true })).toBeFocused();
  await page.getByRole('searchbox', { name: 'Search results' }).fill('no-such-process');
  await expect(page.locator('#inspector').getByRole('heading', { name: 'Inspect an observation' })).toBeVisible();
  await expect(page.locator('#inspector').getByRole('heading', { name: 'reid-demo', exact: true })).toHaveCount(0);
});

test('compact inspection reveals details and returns focus to the selected row', async () => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await page.getByLabel('Allow unisolated development analysis').check();
  await page.getByRole('button', { name: 'Run training capture' }).click();
  await page.getByRole('button', { name: 'Inspect reid-demo' }).click();
  await expect(page.locator('#inspector').getByRole('heading', { name: 'reid-demo', exact: true })).toBeInViewport();
  await expect(page.locator('#inspector').getByText('Virtual object address', { exact: true })).toBeInViewport();
  await page.getByRole('button', { name: 'Back to results', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Inspect reid-demo' })).toBeFocused();
  await expect(page.getByRole('button', { name: 'Inspect reid-demo' })).toBeInViewport();
});
