const { EventEmitter } = require('node:events');
const { spawn } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const fs = require('node:fs/promises');
const { constants } = require('node:fs');
const path = require('node:path');

const MAX_JSON = 16 * 1024 * 1024;
const KINDS = new Set(['image', 'symbols', 'profile', 'inventory']);

function fileIdentity(info) {
  return [info.dev, info.ino, info.size, info.mtimeNs, info.ctimeNs].map(String).join(':');
}

async function readBounded(file, limit = MAX_JSON) {
  const handle = await fs.open(file, 'r');
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > limit) throw new Error('Select a regular file within the metadata size limit.');
    const parts = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(65536, limit + 1 - total));
      const { bytesRead } = await handle.read(buffer);
      if (!bytesRead) return Buffer.concat(parts, total).toString('utf8');
      total += bytesRead;
      if (total > limit) throw new Error('Metadata exceeds the size limit.');
      parts.push(buffer.subarray(0, bytesRead));
    }
  } finally {
    await handle.close();
  }
}

function runProcess(executable, args, { signal, timeout = 3650000, maxOutput = 18 * 1024 * 1024, accepted = [0] } = {}) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error('Analysis cancelled.'));
    const child = spawn(executable, args, { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    const stdout = [];
    const stderr = [];
    let size = 0;
    let failure;
    const stop = error => { failure ??= error; child.kill(); };
    const abort = () => stop(new Error('Analysis cancelled.'));
    const timer = setTimeout(() => stop(new Error('Engine time limit exceeded.')), timeout);
    signal?.addEventListener('abort', abort, { once: true });
    const collect = destination => chunk => {
      size += chunk.length;
      if (size > maxOutput) stop(new Error('Engine output size limit exceeded.'));
      else destination.push(chunk);
    };
    child.stdout.on('data', collect(stdout));
    child.stderr.on('data', collect(stderr));
    const cleanup = () => { clearTimeout(timer); signal?.removeEventListener('abort', abort); };
    child.once('error', error => { cleanup(); reject(error); });
    child.once('close', code => {
      cleanup();
      if (failure) return reject(failure);
      const result = { code, stdout: Buffer.concat(stdout).toString('utf8'), stderr: Buffer.concat(stderr).toString('utf8') };
      if (!accepted.includes(code)) return reject(new Error(result.stderr.trim().slice(0, 4096) || `Engine exited with status ${code}.`));
      resolve(result);
    });
  });
}

function resolveAppAsset(input, root) {
  const url = new URL(input);
  if (url.protocol !== 'app:' || url.hostname !== 'reid' || url.username || url.password || url.port) throw new Error('Unsupported app origin.');
  const relative = decodeURIComponent(url.pathname).replace(/^\/+/, '') || 'index.html';
  if (relative.includes('\\') || relative.includes('\0')) throw new Error('Invalid asset path.');
  const candidate = path.resolve(root, relative);
  const difference = path.relative(root, candidate);
  if (difference.startsWith('..') || path.isAbsolute(difference)) throw new Error('Invalid asset path.');
  if (!['.html', '.css', '.js', '.svg', '.woff2'].includes(path.extname(candidate))) throw new Error('Unsupported asset type.');
  return candidate;
}

function integer(value, fallback, max, name) {
  const result = value === undefined ? fallback : value;
  if (!Number.isSafeInteger(result) || result < 1 || result > max) throw new Error(`${name} must be an integer between 1 and ${max}.`);
  return result;
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
}

function field(value) { return value?.state === 'known' ? value.value : value?.state || 'unknown'; }

function renderReport(result) {
  const inventory = result.inventory || {};
  const table = (headings, rows) => `<table><thead><tr>${headings.map(value => `<th>${escapeHtml(value)}</th>`).join('')}</tr></thead><tbody>${rows.map(row => `<tr>${row.map(value => `<td>${escapeHtml(value)}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'"><title>${escapeHtml(result.name)} — Reid report</title><style>body{font:16px/1.6 system-ui;margin:40px;color:#17252a;max-width:1200px}table{border-collapse:collapse;width:100%;margin:20px 0}th,td{text-align:left;padding:10px;border-bottom:1px solid #ccd4d8;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere}h1,h2{line-height:1.25}</style><h1>${escapeHtml(result.name)}</h1><p>Reid experimental memory analysis. Coverage: ${escapeHtml(inventory.coverage?.status || 'unknown')}. Verification: ${escapeHtml(result.verification || 'not recorded')}.</p><p>These observations are candidates, not proof of live processes or malware. No real OS target qualification is claimed. Checksums are not authentication.</p><h2>Processes</h2>${table(['PID', 'Name', 'Object address', 'Lifecycle'], (inventory.processes || []).map(row => [field(row.pid), field(row.name), row.object_address, row.lifecycle]))}<h2>Kernel modules</h2>${table(['Name', 'Base', 'Size', 'Extent state'], (inventory.modules || []).map(row => [field(row.name), field(row.base), field(row.size), row.extent?.state]))}<h2>Structural findings</h2>${table(['Rule', 'Severity', 'Condition'], (result.findings?.findings || []).map(row => [row.rule_id, row.severity, JSON.stringify(row.condition)]))}<h2>Coverage and limitations</h2><pre>${escapeHtml(JSON.stringify({ coverage: inventory.coverage, features: inventory.feature_coverage, limitations: inventory.limitations, assurance: inventory.assurance }, null, 2))}</pre><h2>Source identity</h2><pre>${escapeHtml(inventory.source_sha256)}</pre><p>The exported inventory JSON retains the full field and page-walk evidence.</p></html>`;
}

class Workbench extends EventEmitter {
  constructor({ engine, demo, storage }) {
    super();
    this.engine = engine;
    this.demo = demo;
    this.storage = storage;
    this.files = new Map();
    this.active = null;
  }

  async initialize() {
    await fs.mkdir(this.storage, { recursive: true, mode: 0o700 });
    let version;
    try { version = (await runProcess(this.engine, ['--version'], { timeout: 10000 })).stdout.trim(); }
    catch { version = null; }
    return { engine: version, history: await this.history(), platform: process.platform };
  }

  async admit(kind, file) {
    if (!KINDS.has(kind) || typeof file !== 'string' || file.length > 32768) throw new Error('Invalid file selection.');
    const info = await fs.stat(file, { bigint: true });
    if (!info.isFile()) throw new Error('Select a regular file.');
    if (kind !== 'image' && info.size > MAX_JSON) throw new Error('Metadata exceeds the 16 MiB limit.');
    const id = randomUUID();
    const selection = { id, kind, name: path.basename(file), size: String(info.size) };
    this.files.set(id, { ...selection, path: path.resolve(file), identity: fileIdentity(info) });
    while (this.files.size > 100) this.files.delete(this.files.keys().next().value);
    return selection;
  }

  selected(id, kind) {
    const selection = this.files.get(id);
    if (!selection || selection.kind !== kind) throw new Error(`Select a valid ${kind} file capability.`);
    return selection;
  }

  async assertSelection(selection) {
    try {
      const info = await fs.stat(selection.path, { bigint: true });
      if (!info.isFile() || fileIdentity(info) !== selection.identity) throw new Error('File identity mismatch.');
    } catch { throw new Error(`Selected ${selection.kind} file changed. Select it again before analysis.`); }
  }

  async history() {
    try {
      const entries = JSON.parse(await readBounded(path.join(this.storage, 'catalog.json'), 1024 * 1024));
      if (!Array.isArray(entries)) throw new Error('Invalid case catalog.');
      return entries.filter(entry => /^[0-9a-f-]{36}$/.test(entry.id) && typeof entry.name === 'string').slice(0, 50);
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
  }

  cancel() {
    if (!this.active || this.active.finalizing) return false;
    this.active.controller.abort();
    return true;
  }

  async runDemo(options = {}) {
    if (!options.developerMode) throw new Error('Explicit consent to unisolated development analysis is required.');
    if (this.active) throw new Error('An analysis is already active.');
    return this.withJob(async context => {
      const image = await this.admit('image', path.join(this.demo, 'memory.lime'));
      const symbols = await this.admit('symbols', path.join(this.demo, 'symbols.json'));
      const profile = await this.admit('profile', path.join(this.demo, 'profile.json'));
      return this.pipeline({ ...options, image: image.id, symbols: symbols.id, profile: profile.id, features: ['processes', 'modules'], name: 'Training capture', demo: true }, context);
    });
  }

  async analyze(options = {}) {
    if (!options.developerMode) throw new Error('Explicit consent to unisolated development analysis is required.');
    if (this.active) throw new Error('An analysis is already active.');
    return this.withJob(context => this.pipeline(options, context));
  }

  async withJob(operation) {
    if (this.active) throw new Error('An analysis is already active.');
    const context = { id: randomUUID(), controller: new AbortController() };
    this.active = context;
    try {
      await fs.mkdir(path.join(this.storage, context.id), { recursive: true, mode: 0o700 });
      const result = await operation(context);
      if (context.controller.signal.aborted) throw new Error('Analysis cancelled.');
      return result;
    } finally { this.active = null; }
  }

  progress(context, phase, message) {
    if (context.controller.signal.aborted) throw new Error('Analysis cancelled.');
    this.emit('progress', { jobId: context.id, phase, message });
  }

  async pipeline(options, context) {
    const image = this.selected(options.image, 'image');
    const symbols = this.selected(options.symbols, 'symbols');
    const profile = this.selected(options.profile, 'profile');
    for (const selection of [image, symbols, profile]) await this.assertSelection(selection);
    const features = options.features ?? ['processes', 'modules'];
    if (!Array.isArray(features) || features.length < 1 || features.length > 2 || new Set(features).size !== features.length || features.some(value => !['processes', 'modules'].includes(value))) throw new Error('Select processes, modules, or both.');
    const readMiB = integer(options.readMiB, 4096, 1048576, 'Read budget');
    const timeout = integer(options.timeout, 300, 3600, 'Deadline');
    const nodes = integer(options.nodes, 4096, 100000, 'Node limit');
    const size = (await fs.stat(image.path)).size;
    if (BigInt(size) * 2n > BigInt(readMiB) * 1048576n) throw new Error('Read budget must cover both full source-hash passes. Increase the read budget in advanced settings.');
    this.progress(context, 'analyzing', 'Hashing evidence, translating addresses and reconstructing the requested inventories.');
    const directory = path.join(this.storage, context.id);
    const inventoryPath = path.join(directory, 'inventory.json');
    const findingsPath = path.join(directory, 'findings.json');
    const settings = { signal: context.controller.signal, timeout: (timeout + 15) * 1000 };
    const analysis = await runProcess(this.engine, ['analyze', '--image', image.path, '--symbols', symbols.path, '--profile', profile.path, '--output', inventoryPath, '--features', features.join(','), '--max-read-bytes', String(readMiB * 1048576), '--timeout-seconds', String(timeout), '--max-processes', String(nodes), '--max-modules', String(nodes), '--developer-mode'], { ...settings, accepted: [0, 2] });
    this.progress(context, 'verifying', 'Checking the source digest and recorded field, header and page-table bytes.');
    await runProcess(this.engine, ['verify', '--result', inventoryPath, '--image', image.path], settings);
    this.progress(context, 'detecting', 'Evaluating bounded structural consistency rules over the inventory.');
    const detection = await runProcess(this.engine, ['detect', '--analysis', inventoryPath, '--output', findingsPath, '--developer-mode'], { ...settings, accepted: [0, 2] });
    this.progress(context, 'reproducing', 'Reproducing findings from their exact linked inventory and recorded rule limits.');
    await runProcess(this.engine, ['verify-findings', '--result', findingsPath, '--analysis', inventoryPath], settings);
    for (const selection of [image, symbols, profile]) await this.assertSelection(selection);
    const inventory = JSON.parse(await readBounded(inventoryPath)).payload;
    const findings = JSON.parse(await readBounded(findingsPath)).payload;
    const result = { id: context.id, name: typeof options.name === 'string' && options.name.trim() ? options.name.trim().slice(0, 120) : image.name, image: image.name, created: new Date().toISOString(), demo: Boolean(options.demo), verification: 'source_and_rules_verified', inventory, findings, inspection: inventory.image_layout, diagnostics: [analysis.stderr.trim(), detection.stderr.trim()] };
    context.finalizing = true;
    this.progress(context, 'saving', 'Saving the verified local case.');
    await this.save(result);
    return result;
  }

  async save(result) {
    const summary = { id: result.id, name: result.name, image: result.image, created: result.created, demo: result.demo, coverage: result.inventory.coverage?.status || 'unknown', imported: result.imported || false };
    const directory = path.join(this.storage, result.id);
    await fs.writeFile(path.join(directory, 'case.json'), JSON.stringify(summary), { flag: 'wx', mode: 0o600 });
    const entries = [summary, ...(await this.history()).filter(entry => entry.id !== result.id)].slice(0, 50);
    const temporary = path.join(this.storage, `catalog-${randomUUID()}.tmp`);
    await fs.writeFile(temporary, JSON.stringify(entries), { flag: 'wx', mode: 0o600 });
    await fs.rename(temporary, path.join(this.storage, 'catalog.json'));
  }

  async openCase(id) {
    if (typeof id !== 'string' || !/^[0-9a-f-]{36}$/.test(id)) throw new Error('Invalid case identifier.');
    const summary = (await this.history()).find(entry => entry.id === id);
    if (!summary) throw new Error('Saved case not found.');
    const directory = path.join(this.storage, id);
    const inventoryPath = path.join(directory, 'inventory.json');
    await runProcess(this.engine, ['verify', '--result', inventoryPath]);
    const inventory = JSON.parse(await readBounded(inventoryPath)).payload;
    let findings = null;
    if (!summary.imported) {
      const findingsPath = path.join(directory, 'findings.json');
      await runProcess(this.engine, ['verify-findings', '--result', findingsPath, '--analysis', inventoryPath]);
      findings = JSON.parse(await readBounded(findingsPath)).payload;
    }
    return { ...summary, inventory, findings, inspection: inventory.image_layout, verification: summary.imported ? 'saved_checksum_verified' : 'saved_checksums_and_rules_verified', diagnostics: [] };
  }

  async importInventory(capability) {
    const selected = this.selected(capability, 'inventory');
    return this.withJob(async context => {
      await this.assertSelection(selected);
      const destination = path.join(this.storage, context.id, 'inventory.json');
      await fs.writeFile(destination, await readBounded(selected.path), { flag: 'wx', mode: 0o600 });
      await this.assertSelection(selected);
      this.progress(context, 'verifying', 'Checking the saved inventory checksum and representation. Source bytes are not checked.');
      await runProcess(this.engine, ['verify', '--result', destination], { signal: context.controller.signal });
      const inventory = JSON.parse(await readBounded(destination)).payload;
      const result = { id: context.id, name: selected.name, image: 'Source not attached', created: new Date().toISOString(), imported: true, inventory, findings: null, inspection: inventory.image_layout, verification: 'saved_checksum_verified', diagnostics: [] };
      context.finalizing = true;
      this.progress(context, 'saving', 'Saving the imported inventory.');
      await this.save(result);
      return result;
    });
  }

  async exportCase(id, destination, format) {
    const result = await this.openCase(id);
    const directory = path.join(this.storage, id);
    if (format === 'report') return fs.writeFile(destination, renderReport(result), { flag: 'wx', mode: 0o600 });
    if (format === 'inventory') return fs.copyFile(path.join(directory, 'inventory.json'), destination, constants.COPYFILE_EXCL);
    if (format === 'findings' && result.findings) return fs.copyFile(path.join(directory, 'findings.json'), destination, constants.COPYFILE_EXCL);
    throw new Error('Select an available export format.');
  }
}

module.exports = { Workbench, runProcess, readBounded, renderReport, resolveAppAsset };
