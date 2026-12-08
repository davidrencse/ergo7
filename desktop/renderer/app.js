const paths = {
  plus: '<path d="M12 5v14M5 12h14"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5 9-5ZM3 12l9 5 9-5M3 16l9 5 9-5"/>',
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 1v5m6-5v5M9 18v5m6-5v5M1 9h5m-5 6h5m12-6h5m-5 6h5M10 10h4v4h-4z"/>',
  alert: '<path d="m12 3 10 18H2L12 3ZM12 9v5m0 3v.1"/>',
  close: '<path d="m6 6 12 12M6 18 18 6"/>',
  folder: '<path d="M3 6h6l2 2h10v12H3V6Z"/>',
  drive: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 14h18m-4 3h1M7 7v3m4-3v3m4-3v3"/>',
  brackets: '<path d="M8 4H4v16h4M16 4h4v16h-4m-6-5 4-6"/>',
  sliders: '<path d="M4 7h7m4 0h5M4 17h3m4 0h9M11 4v6M7 14v6"/>',
  shield: '<path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6l8-3Z"/><path d="m8 12 3 3 5-6"/>',
  play: '<path d="m8 4 12 8-12 8V4Z"/>',
  list: '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8m-8 4h8m-8 4h5"/>',
  box: '<path d="m12 3 9 5v9l-9 5-9-5V8l9-5Zm-9 5 9 5 9-5m-9 5v9M8 5l9 5"/>',
  flag: '<path d="M5 22V3m0 1c4-3 10 3 14 0v10c-4 3-10-3-14 0"/>',
  download: '<path d="M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5"/>',
  document: '<path d="M5 3h9l5 5v13H5V3Zm9 0v6h5M9 13h6m-6 4h6"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  'chevron-left': '<path d="m14 6-6 6 6 6"/>',
  'chevron-right': '<path d="m10 6 6 6-6 6"/>',
  pointer: '<path d="m5 3 15 10-7 1-3 7L5 3Z"/>',
};

const $ = selector => document.querySelector(selector);
const node = (tag, text, className) => {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = String(text);
  if (className) element.className = className;
  return element;
};
function icon(name) {
  const element = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  element.setAttribute('viewBox', '0 0 24 24');
  element.setAttribute('aria-hidden', 'true');
  element.innerHTML = paths[name] || paths.document;
  return element;
}
document.querySelectorAll('[data-icon]').forEach(element => element.append(icon(element.dataset.icon)));

const setupBreakpoint = window.matchMedia('(width < 1050px)');
function alignSetupOrder() {
  const grid = $('.setup-grid');
  const first = setupBreakpoint.matches ? $('.training-panel') : $('#analysis-form');
  if (grid.firstElementChild === first) return;
  const focused = document.activeElement;
  grid.prepend(first);
  if (focused && focused !== document.body && focused.isConnected) focused.focus({ preventScroll: true });
}
setupBreakpoint.addEventListener('change', alignSetupOrder);
alignSetupOrder();

const state = { files: {}, result: null, tab: 'processes', page: 0, selection: null, busy: false, engine: false, history: [] };
const verificationNames = { source_and_rules_verified: 'Source bytes and rules verified', saved_checksums_and_rules_verified: 'Saved checksums and rules verified', saved_checksum_verified: 'Saved inventory checksum verified' };
const ruleNames = { 'REID-MODULE-OVERLAP': 'Module range overlap', 'REID-TRAVERSAL-ISSUE': 'Reported traversal inconsistency' };
const displayField = value => value?.state === 'known' ? typeof value.value === 'object' ? JSON.stringify(value.value) : String(value.value) : value?.state || 'unknown';
const pretty = value => String(value || 'unknown').replaceAll('_', ' ');
const bytes = value => {
  const number = Number(value);
  if (!Number.isFinite(number)) return String(value || 'unknown');
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const index = Math.min(units.length - 1, Math.max(0, Math.floor(Math.log2(Math.max(1, number)) / 10)));
  return `${new Intl.NumberFormat(undefined, { maximumFractionDigits: index ? 1 : 0 }).format(number / 1024 ** index)} ${units[index]}`;
};

async function request(promise) {
  const response = await promise;
  if (!response?.ok) throw new Error(response?.error || 'The application did not return a result.');
  return response.value;
}

function error(message) {
  $('#error-message').textContent = message;
  $('#error').hidden = false;
  $('#status-text').textContent = 'Action needs attention';
}

let toastTimer;
function notify(message) {
  $('#notification').textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('#notification').textContent = ''; }, 6000);
}

function show(view) {
  for (const name of ['setup', 'running', 'results']) $(`#${name}-view`).hidden = name !== view;
  $('#main').scrollTop = 0;
}

function updateAdmission() {
  const consent = $('#developer-consent').checked;
  $('#run-demo').disabled = state.busy || !consent || !state.engine;
  $('#start-analysis').disabled = state.busy || !consent || !state.engine || !['image', 'symbols', 'profile'].every(kind => state.files[kind]);
  $('#new-analysis').disabled = state.busy;
  $('#workspace-link').disabled = state.busy;
  $('#open-inventory').disabled = state.busy || !state.engine;
  document.querySelectorAll('[data-pick],.case-link').forEach(button => { button.disabled = state.busy; });
  $('#form-note').textContent = !state.engine ? 'Engine unavailable. Run npm run desktop:prepare, then restart Reid.' : $('#start-analysis').disabled ? 'Select all three files and allow development analysis to continue.' : 'Ready to reconstruct the selected development capture.';
}

async function choose(kind) {
  try {
    const file = await request(window.reid.chooseFile(kind));
    if (file) {
      state.files[kind] = file;
      const label = $(`#${kind}-label`);
      label.textContent = `${file.name} (${bytes(file.size)})`;
      label.title = file.name;
      label.classList.add('chosen');
      const button = $(`[data-pick="${kind}"]`);
      button.textContent = 'Change';
      updateAdmission();
    }
  } catch (failure) { error(failure.message); }
}

async function loadHistory() {
  state.history = await request(window.reid.history());
  renderHistory();
}

function renderHistory() {
  $('#history-count').textContent = String(state.history.length);
  const list = $('#history-list');
  list.replaceChildren();
  if (!state.history.length) list.append(node('p', 'Completed analyses will appear here.', 'rail-empty'));
  for (const entry of state.history) {
    const button = node('button', undefined, `case-link${entry.id === state.result?.id ? ' selected' : ''}`);
    button.setAttribute('aria-label', `Open saved case ${entry.name}`);
    button.append(icon('document'));
    const copy = node('div');
    copy.append(node('strong', entry.name), node('small', `${new Date(entry.created).toLocaleDateString()} / ${pretty(entry.coverage)}`));
    button.append(copy);
    button.disabled = state.busy;
    button.addEventListener('click', () => loadCase(entry.id));
    list.append(button);
  }
}

async function loadCase(id) {
  if (state.busy) return;
  state.busy = true;
  updateAdmission();
  $('#status-text').textContent = 'Verifying saved case';
  try {
    const result = await request(window.reid.openCase(id));
    renderResult(result);
  } catch (failure) { error(failure.message); }
  finally { state.busy = false; updateAdmission(); }
}

async function run(action) {
  if (state.busy) return;
  state.busy = true;
  $('#error').hidden = true;
  $('#cancel-job').disabled = false;
  $('#cancel-job').textContent = 'Cancel analysis';
  $('#phase-title').textContent = 'Preparing analysis';
  $('#phase-message').textContent = 'Admitting the selected inputs.';
  document.querySelectorAll('[data-phase]').forEach(element => element.classList.remove('current', 'done'));
  updateAdmission();
  show('running');
  $('#status-text').textContent = 'Analysis running';
  try {
    const result = await request(action());
    if (result) { await loadHistory(); renderResult(result); }
    else { show('setup'); $('#status-text').textContent = 'Ready'; }
  } catch (failure) {
    show('setup');
    if (/cancelled/i.test(failure.message)) { notify('Analysis cancelled. No completed case was published.'); $('#status-text').textContent = 'Cancelled'; }
    else error(failure.message);
  } finally { state.busy = false; updateAdmission(); }
}

function renderResult(result) {
  state.result = result;
  state.tab = 'processes';
  state.page = 0;
  state.selection = null;
  $('#search-results').value = '';
  $('#sort-results').value = 'natural';
  $('#error').hidden = true;
  $('#result-title').textContent = result.name;
  $('#result-subtitle').textContent = `${result.image} / ${new Date(result.created).toLocaleString()}`;
  const complete = result.inventory.coverage?.status === 'complete';
  $('#coverage-badge').textContent = complete ? 'Requested methods complete' : 'Partial coverage';
  $('#coverage-badge').className = `badge${complete ? '' : ' warning'}`;
  $('#verification-label').textContent = verificationNames[result.verification] || 'Verification not recorded';
  $('#result-method').textContent = `${result.inspection?.format === 'lime' ? 'LiME v1' : result.inspection?.format === 'raw' ? 'Raw image' : 'Saved inventory'} / ${result.inventory.configuration?.profile?.architecture || 'Explicit target profile'}`;
  $('#sample-badge').hidden = !result.demo;
  $('#process-count').textContent = String(result.inventory.processes?.length || 0);
  $('#module-count').textContent = String(result.inventory.modules?.length || 0);
  $('#finding-count').textContent = result.findings ? String(result.findings.findings?.length || 0) : '—';
  $('#status-text').textContent = complete ? 'Requested methods complete' : 'Partial result available';
  renderHistory();
  selectTab('processes');
  show('results');
  $('#result-title').tabIndex = -1;
  $('#result-title').focus({ preventScroll: true });
}

function selectTab(tab) {
  state.tab = tab;
  state.page = 0;
  state.selection = null;
  $('#search-results').value = '';
  $('#sort-results').value = 'natural';
  document.querySelectorAll('[data-tab]').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.tab === tab)));
  const table = ['processes', 'modules', 'findings'].includes(tab);
  for (const selector of ['#table-toolbar', '#table-container', '#pagination', '#scope-note']) $(selector).hidden = !table;
  $('#capture-content').hidden = tab !== 'capture';
  $('#coverage-content').hidden = tab !== 'coverage';
  $('#empty-results').hidden = true;
  inspectorEmpty();
  if (table) renderTable();
  if (tab === 'capture') renderCapture();
  if (tab === 'coverage') renderCoverage();
}

function records() {
  if (state.tab === 'findings') return state.result.findings?.findings || [];
  return state.result.inventory[state.tab] || [];
}

function recordName(record) { return state.tab === 'findings' ? ruleNames[record.rule_id] || record.rule_id : displayField(record.name); }
function address(record) { try { return BigInt(record.object_address || record.condition?.start || '0'); } catch { return 0n; } }

function renderTable() {
  const rows = records();
  const query = $('#search-results').value.toLocaleLowerCase();
  let filtered = rows.filter(row => [recordName(row), displayField(row.pid), row.object_address, displayField(row.base), row.id, row.rule_id].some(value => String(value || '').toLocaleLowerCase().includes(query)));
  const sort = $('#sort-results').value;
  if (sort === 'name') filtered = filtered.toSorted((a, b) => recordName(a).localeCompare(recordName(b)));
  if (sort === 'address') filtered = filtered.toSorted((a, b) => address(a) < address(b) ? -1 : address(a) > address(b) ? 1 : 0);
  state.page = Math.min(state.page, Math.max(0, Math.ceil(filtered.length / 100) - 1));
  const visible = filtered.slice(state.page * 100, state.page * 100 + 100);
  if (state.selection && !visible.some(record => record.id === state.selection)) {
    state.selection = null;
    inspectorEmpty();
  }
  const headings = state.tab === 'processes' ? ['Process name', 'PID', 'Object address', 'Lifecycle'] : state.tab === 'modules' ? ['Module name', 'Base address', 'Size', 'Extent'] : ['Condition', 'Severity', 'Scope', 'Rule revision'];
  const headRow = node('tr');
  headings.forEach(text => { const heading = node('th', text); heading.scope = 'col'; headRow.append(heading); });
  $('#result-head').replaceChildren(headRow);
  $('#result-body').replaceChildren();
  for (const record of visible) {
    const row = node('tr');
    if (state.selection === record.id) row.classList.add('selected');
    const first = node('td');
    const name = recordName(record);
    const button = node('button', undefined, 'row-button');
    button.setAttribute('aria-label', `Inspect ${name}`);
    button.setAttribute('aria-pressed', String(state.selection === record.id));
    button.setAttribute('aria-controls', 'inspector-content');
    button.dataset.recordId = record.id;
    button.append(icon(state.tab === 'findings' ? 'flag' : state.tab === 'modules' ? 'box' : 'list'), node('span', name));
    button.addEventListener('click', () => {
      state.selection = record.id;
      document.querySelectorAll('#result-body tr').forEach(element => element.classList.remove('selected'));
      document.querySelectorAll('.row-button').forEach(element => element.setAttribute('aria-pressed', 'false'));
      row.classList.add('selected');
      button.setAttribute('aria-pressed', 'true');
      inspect(record);
    });
    first.append(button);
    row.append(first);
    const values = state.tab === 'processes' ? [displayField(record.pid), record.object_address, pretty(record.lifecycle)] : state.tab === 'modules' ? [displayField(record.base), record.size?.state === 'known' ? bytes(record.size.value) : displayField(record.size), pretty(record.extent?.state)] : [pretty(record.severity), pretty(record.scope), record.revision];
    values.forEach((text, index) => row.append(node('td', text, state.tab !== 'findings' && (index === 1 && state.tab === 'processes' || index === 0 && state.tab === 'modules') ? 'mono' : undefined)));
    $('#result-body').append(row);
  }
  const notes = { processes: 'Candidates from the supplied task list; no system-wide absence or liveness claim.', modules: 'Reported kernel-module metadata; image contents and executable mappings are not validated.', findings: 'Structural conditions for review. Missing memory alone does not imply malware.' };
  const coverage = state.result.inventory.feature_coverage?.[state.tab];
  $('#scope-note').textContent = `${notes[state.tab]}${coverage ? ` Method status: ${pretty(coverage.status)}.` : ''}`;
  $('#empty-results').hidden = visible.length !== 0;
  if (!visible.length) {
    const unrequested = coverage && coverage.status !== 'complete' && !rows.length;
    $('#empty-title').textContent = query ? 'No matching observations' : unrequested ? `Inventory ${pretty(coverage.status)}` : state.tab === 'findings' ? state.result.findings ? 'No reported conditions' : 'Rules were not evaluated' : 'No observations returned';
    $('#empty-description').textContent = query ? 'Try a different name, ID or address.' : unrequested ? 'This is not a complete empty inventory. Review the coverage tab for the reason.' : state.tab === 'findings' ? 'Review evaluation coverage before interpreting this result. No malware-free assessment is made.' : 'An empty list does not establish system-wide absence.';
  }
  $('#page-label').textContent = `${filtered.length ? state.page * 100 + 1 : 0}–${Math.min((state.page + 1) * 100, filtered.length)} of ${filtered.length} observations`;
  $('#previous-page').disabled = state.page === 0;
  $('#next-page').disabled = (state.page + 1) * 100 >= filtered.length;
}

function inspectorEmpty() {
  $('#back-results').hidden = true;
  const content = node('div', undefined, 'inspector-empty');
  content.append(icon('pointer'), node('h2', 'Inspect an observation'), node('p', 'Select a row to follow its fields, source locations and page-table decisions.'));
  $('#inspector-content').replaceChildren(content);
}

function pair(list, name, value, mono = false) { list.append(node('dt', name), node('dd', value, mono ? 'mono' : undefined)); }
function rawDetails(parent, title, value) {
  const details = node('details', undefined, 'raw-details');
  details.append(node('summary', title), node('pre', JSON.stringify(value, null, 2).slice(0, 65536)));
  parent.append(details);
}

function inspect(record) {
  const content = $('#inspector-content');
  content.replaceChildren(node('h2', recordName(record)), node('p', state.tab === 'findings' ? 'A structural review condition, not a malware verdict.' : 'Listed candidate. Captured links do not prove live execution.', 'detail-description'));
  const list = node('dl', undefined, 'detail-list');
  pair(list, 'Observation ID', record.id, true);
  if (record.object_address) pair(list, 'Virtual object address', record.object_address, true);
  pair(list, 'Method', record.method || `${record.rule_id}/${record.revision}`);
  if (record.layout_digest) pair(list, 'Layout identity', record.layout_digest, true);
  content.append(list);
  if (state.tab === 'findings') {
    const condition = node('dl', undefined, 'detail-list');
    for (const [key, value] of Object.entries(record.condition || {})) pair(condition, pretty(key), typeof value === 'object' ? JSON.stringify(value) : value, true);
    content.append(condition);
    const explanation = node('section', undefined, 'evidence-field');
    explanation.append(node('h3', 'Alternative explanations'));
    const alternatives = node('ul');
    for (const value of record.alternative_explanations || []) alternatives.append(node('li', value));
    explanation.append(alternatives);
    content.append(explanation);
    rawDetails(content, 'Linked evidence references', record.evidence);
    const exportButton = node('button', 'Export findings JSON', 'button small');
    exportButton.addEventListener('click', () => exportResult('findings'));
    content.append(exportButton);
  } else {
    for (const key of state.tab === 'processes' ? ['name', 'pid'] : ['name', 'base', 'size', 'extent']) {
      const value = record[key];
      const section = node('section', undefined, 'evidence-field');
      section.append(node('h3', `${pretty(key)} / ${pretty(value?.state)}`), node('p', displayField(value), 'mono'));
      if (value?.reason) section.append(node('p', value.reason));
      if (value?.data?.length) {
        const spans = node('dl', undefined, 'detail-list');
        for (const span of value.data.slice(0, 8)) {
          pair(spans, 'Physical address', span.physical_address, true);
          pair(spans, 'File offset / bytes', `${span.file_offset} / ${span.length}`, true);
        }
        section.append(spans);
      }
      if (value?.walks?.length) {
        const walk = node('details');
        walk.append(node('summary', `${value.walks.length} page walk${value.walks.length === 1 ? '' : 's'}`), node('pre', JSON.stringify(value.walks, null, 2).slice(0, 32768)));
        section.append(walk);
      }
      content.append(section);
    }
  }
  rawDetails(content, 'Raw observation', record);
  $('#back-results').hidden = false;
  const heading = content.querySelector('h2');
  heading.tabIndex = -1;
  if (window.matchMedia('(width < 1050px)').matches) $('#inspector').scrollIntoView({ block: 'start' });
  heading.focus({ preventScroll: true });
}

function simpleTable(headings, rows) {
  const table = node('table', undefined, 'results-table');
  const head = node('thead');
  const headingRow = node('tr');
  headings.forEach(text => headingRow.append(node('th', text)));
  head.append(headingRow);
  const body = node('tbody');
  for (const row of rows) { const element = node('tr'); row.forEach(text => element.append(node('td', text, 'mono'))); body.append(element); }
  table.append(head, body);
  const wrapper = node('div', undefined, 'table-container');
  wrapper.append(table);
  return wrapper;
}

function renderCapture() {
  const capture = state.result.inspection;
  const content = $('#capture-content');
  content.replaceChildren();
  if (!capture) { content.append(node('h2', 'Capture layout unavailable'), node('p', 'This inventory does not include container metadata.')); return; }
  content.append(node('h2', capture.format === 'lime' ? 'Uncompressed LiME v1' : 'Explicit raw mapping'), node('p', `${bytes(capture.file_length)} source file. ${bytes(capture.mapped_bytes)} mapped physical bytes. Acquisition completeness was not assessed.`));
  content.append(simpleTable(['Physical start', 'End (exclusive)', 'File offset', 'Length'], (capture.ranges || []).slice(0, 100).map(range => [range.physical_start, range.end_exclusive, range.file_offset, bytes(range.length)])));
  if ((capture.ranges?.length || 0) > 100) content.append(node('p', 'Showing the first 100 ranges. Export JSON for the complete mapping.'));
  content.append(node('h3', 'Unavailable intervals'));
  if (capture.interior_gaps?.length) content.append(simpleTable(['Physical start', 'End (exclusive)', 'Length'], capture.interior_gaps.slice(0, 100).map(range => [range.physical_start, range.end_exclusive, bytes(range.length)])));
  else content.append(node('p', 'No interior gaps were recorded. This does not establish that all system RAM was captured.'));
  content.append(node('h3', 'Source SHA-256'), node('p', state.result.inventory.source_sha256, 'digest'));
  content.append(node('p', 'The layout report itself is metadata-only. Consult the case verification status for source-byte checks.'));
  rawDetails(content, 'Container header evidence', capture.headers || []);
}

function renderCoverage() {
  const content = $('#coverage-content');
  content.replaceChildren(node('h2', 'Method coverage'), node('p', 'Completion describes the requested methods, not the completeness or forensic truth of the captured system.'));
  for (const [name, coverage] of Object.entries(state.result.inventory.feature_coverage || {})) {
    const row = node('div', undefined, 'coverage-row');
    const copy = node('div');
    copy.append(node('strong', pretty(name)), node('span', coverage.scope || coverage.method || 'Scope not recorded'), node('span', `Stop reason: ${pretty(coverage.stop_reason)}`));
    row.append(copy, node('span', pretty(coverage.status), `badge${coverage.status === 'complete' ? '' : ' warning'}`));
    content.append(row);
  }
  content.append(node('h3', 'Assurance'));
  for (const [name, value] of Object.entries(state.result.inventory.assurance || {})) {
    const row = node('div', undefined, 'coverage-row');
    row.append(node('span', pretty(name)), node('span', pretty(value), 'badge warning'));
    content.append(row);
  }
  content.append(node('h3', 'Limitations'));
  const limitations = node('ul');
  for (const value of [...(state.result.inventory.limitations || []), ...(state.result.findings?.limitations || [])]) limitations.append(node('li', value));
  content.append(limitations);
  if (state.result.imported) content.append(node('p', 'Imported inventory: source bytes were not rechecked and structural rules were not evaluated.'));
  rawDetails(content, 'Rule evaluation coverage', state.result.findings?.rule_evaluations || { status: 'not_evaluated' });
}

async function exportResult(format) {
  if (!state.result || state.busy) return;
  try {
    const result = await request(window.reid.exportCase({ id: state.result.id, format }));
    if (result) notify(`${format === 'report' ? 'Report' : 'JSON'} exported: ${result.name}`);
  } catch (failure) { error(`${failure.message} Choose a new filename if the destination already exists.`); }
}

document.querySelectorAll('[data-pick]').forEach(button => button.addEventListener('click', () => choose(button.dataset.pick)));
$('#developer-consent').addEventListener('change', updateAdmission);
$('#dismiss-error').addEventListener('click', () => { $('#error').hidden = true; });
for (const selector of ['#new-analysis', '#workspace-link']) $(selector).addEventListener('click', () => {
  if (!state.busy) {
    show('setup');
    $('#error').hidden = true;
    $('#status-text').textContent = 'Ready';
    if (selector === '#new-analysis') { $('#analysis-form').scrollIntoView({ block: 'start' }); $('#case-name').focus({ preventScroll: true }); }
  }
});
$('#back-results').addEventListener('click', () => {
  const selected = Array.from(document.querySelectorAll('.row-button')).find(button => button.dataset.recordId === state.selection);
  if (selected) { selected.scrollIntoView({ block: 'center' }); selected.focus({ preventScroll: true }); }
});
$('#run-demo').addEventListener('click', () => run(() => window.reid.runDemo({ developerMode: $('#developer-consent').checked })));
$('#open-inventory').addEventListener('click', () => run(() => window.reid.openInventory()));
$('#analysis-form').addEventListener('submit', event => {
  event.preventDefault();
  const features = ['processes', 'modules'].filter(name => $(`#feature-${name}`).checked);
  run(() => window.reid.analyze({ image: state.files.image?.id, symbols: state.files.symbols?.id, profile: state.files.profile?.id, name: $('#case-name').value, features, readMiB: Number($('#read-budget').value), timeout: Number($('#deadline').value), nodes: Number($('#node-limit').value), developerMode: $('#developer-consent').checked }));
});
$('#cancel-job').addEventListener('click', async () => {
  try { await request(window.reid.cancel()); $('#cancel-job').disabled = true; $('#cancel-job').textContent = 'Cancelling'; }
  catch (failure) { error(failure.message); }
});
document.querySelectorAll('[data-tab]').forEach(button => button.addEventListener('click', () => selectTab(button.dataset.tab)));
$('#search-results').addEventListener('input', () => { state.page = 0; renderTable(); });
$('#sort-results').addEventListener('change', () => { state.page = 0; renderTable(); });
$('#previous-page').addEventListener('click', () => { state.page--; renderTable(); });
$('#next-page').addEventListener('click', () => { state.page++; renderTable(); });
$('#export-inventory').addEventListener('click', () => exportResult('inventory'));
$('#export-report').addEventListener('click', () => exportResult('report'));

async function initialize() {
  if (!window.reid) throw new Error('Open Reid through the desktop application; the native analysis bridge is unavailable.');
  window.reid.onProgress(progress => {
    const titles = { analyzing: 'Reconstructing inventories', verifying: 'Verifying source evidence', detecting: 'Evaluating structural rules', reproducing: 'Reproducing findings', saving: 'Saving local case' };
    $('#phase-title').textContent = titles[progress.phase] || 'Processing';
    $('#phase-message').textContent = progress.message;
    if (progress.phase === 'saving') { $('#cancel-job').disabled = true; $('#cancel-job').textContent = 'Finalizing case'; }
    const order = ['analyzing', 'verifying', 'detecting', 'reproducing', 'saving'];
    const current = order.indexOf(progress.phase);
    document.querySelectorAll('[data-phase]').forEach(element => { const index = order.indexOf(element.dataset.phase); element.classList.toggle('current', index === current); element.classList.toggle('done', index < current); });
  });
  const information = await request(window.reid.initialize());
  state.engine = Boolean(information.engine);
  state.history = information.history;
  $('#engine-version').textContent = information.engine || 'Engine unavailable';
  $('#engine-state').textContent = information.engine ? 'Native analysis engine ready' : 'Prepare desktop resources';
  renderHistory();
  updateAdmission();
}
initialize().catch(failure => error(failure.message));
