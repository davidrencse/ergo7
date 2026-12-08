const { app, BrowserWindow, Menu, dialog, ipcMain, protocol, session } = require('electron');
const fs = require('node:fs/promises');
const path = require('node:path');
const { Workbench, resolveAppAsset } = require('./service.cjs');

app.setName('Reid');
if (!app.isPackaged && process.env.REID_DATA_DIR) app.setPath('userData', path.resolve(process.env.REID_DATA_DIR));
protocol.registerSchemesAsPrivileged([{ scheme: 'app', privileges: { standard: true, secure: true, supportFetchAPI: true } }]);
const origin = 'app://reid/index.html';
const renderer = path.join(__dirname, 'renderer');
const resources = app.isPackaged ? path.join(process.resourcesPath, 'reid') : path.join(__dirname, 'resources');
const workbench = new Workbench({ engine: path.join(resources, 'engine', process.platform === 'win32' ? 'reid.exe' : 'reid'), demo: path.join(resources, 'demo'), storage: path.join(app.getPath('userData'), 'cases') });
let window;

function assertSender(event) {
  if (!window || event.sender !== window.webContents || event.senderFrame !== window.webContents.mainFrame || event.senderFrame.url.split('#')[0] !== origin) throw new Error('Untrusted application frame.');
}

function object(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => !keys.includes(key))) throw new Error('Invalid application request.');
  return value;
}

function handle(channel, callback) {
  ipcMain.handle(channel, async (event, value) => {
    try { assertSender(event); return { ok: true, value: await callback(value) }; }
    catch (error) { return { ok: false, error: String(error.message || error).slice(0, 4096) }; }
  });
}

async function choose(kind) {
  if (!['image', 'symbols', 'profile', 'inventory'].includes(kind)) throw new Error('Unknown file kind.');
  const titles = { image: 'Choose memory image', symbols: 'Choose matching Linux ISF symbols', profile: 'Choose analysis profile', inventory: 'Open Reid inventory' };
  const selected = await dialog.showOpenDialog(window, { title: titles[kind], properties: ['openFile'], ...(kind === 'image' ? {} : { filters: [{ name: 'JSON metadata', extensions: ['json'] }] }) });
  if (selected.canceled || !selected.filePaths[0]) return null;
  return workbench.admit(kind, selected.filePaths[0]);
}

handle('reid:initialize', () => workbench.initialize());
handle('reid:choose-file', kind => choose(kind));
handle('reid:analyze', value => {
  const input = object(value, ['image', 'symbols', 'profile', 'name', 'features', 'readMiB', 'timeout', 'nodes', 'developerMode']);
  if (input.developerMode !== true) throw new Error('Explicit consent to unisolated development analysis is required.');
  return workbench.analyze(input);
});
handle('reid:demo', value => {
  const input = object(value, ['developerMode']);
  if (input.developerMode !== true) throw new Error('Explicit development analysis consent is required.');
  return workbench.runDemo(input);
});
handle('reid:cancel', () => workbench.cancel());
handle('reid:history', () => workbench.history());
handle('reid:open-case', id => workbench.openCase(id));
handle('reid:open-inventory', async () => {
  const selected = await choose('inventory');
  return selected ? workbench.importInventory(selected.id) : null;
});
handle('reid:export', async value => {
  const input = object(value, ['id', 'format']);
  if (!['inventory', 'findings', 'report'].includes(input.format)) throw new Error('Unknown export format.');
  const result = await workbench.openCase(input.id);
  const extension = input.format === 'report' ? 'html' : 'json';
  const name = result.name.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 80) || 'analysis';
  const saved = await dialog.showSaveDialog(window, { title: `Export ${input.format}`, defaultPath: path.join(app.getPath('documents'), `Reid-${name}-${input.format}.${extension}`), filters: [{ name: input.format === 'report' ? 'HTML report' : 'JSON export', extensions: [extension] }] });
  if (saved.canceled || !saved.filePath) return null;
  await workbench.exportCase(input.id, saved.filePath, input.format);
  return { name: path.basename(saved.filePath), format: input.format };
});

workbench.on('progress', event => {
  if (window && !window.isDestroyed()) window.webContents.send('reid:progress', event);
});

app.on('web-contents-created', (_, contents) => {
  contents.on('will-navigate', event => event.preventDefault());
  contents.on('will-attach-webview', event => event.preventDefault());
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
});

async function createWindow() {
  window = new BrowserWindow({ width: 1460, height: 960, minWidth: 960, minHeight: 660, show: false, backgroundColor: '#080808', title: 'Reid — Memory forensics', autoHideMenuBar: true, titleBarStyle: 'hidden', titleBarOverlay: { color: '#080808', symbolColor: '#b3b3b3', height: 44 }, webPreferences: { preload: path.join(__dirname, 'preload.cjs'), contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true, spellcheck: false } });
  window.once('ready-to-show', () => window.show());
  window.on('closed', () => { window = null; workbench.cancel(); });
  await window.loadURL(origin);
}

if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance', () => { if (window) { if (window.isMinimized()) window.restore(); window.focus(); } });
  app.whenReady().then(async () => {
    app.setAppUserModelId('org.reid.workbench');
    Menu.setApplicationMenu(null);
    const isolated = session.defaultSession;
    isolated.setPermissionRequestHandler((_, __, callback) => callback(false));
    isolated.setPermissionCheckHandler(() => false);
    isolated.webRequest.onBeforeRequest({ urls: ['http://*/*', 'https://*/*', 'ws://*/*', 'wss://*/*', 'ftp://*/*'] }, (_, callback) => callback({ cancel: true }));
    protocol.handle('app', async request => {
      try {
        if (request.method !== 'GET') return new Response('Method not allowed', { status: 405 });
        const asset = resolveAppAsset(request.url, renderer);
        const info = await fs.stat(asset);
        if (!info.isFile() || info.size > 4 * 1024 * 1024) return new Response('Asset unavailable', { status: 404 });
        const type = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' }[path.extname(asset)];
        return new Response(await fs.readFile(asset), { headers: { 'Content-Type': type, 'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'", 'X-Content-Type-Options': 'nosniff' } });
      } catch { return new Response('Asset unavailable', { status: 404 }); }
    });
    await createWindow();
    app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
  }).catch(error => { dialog.showErrorBox('Reid could not start', String(error.message || error)); app.quit(); });
  app.on('before-quit', () => workbench.cancel());
  app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
}
