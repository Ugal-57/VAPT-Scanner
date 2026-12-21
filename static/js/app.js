/* =========================================================
   VAPT Scanner — Frontend Logic (app.js)
   ========================================================= */

(function() {
  const originalFetch = window.fetch;
  window.fetch = function() {
    let [resource, config] = arguments;
    if (!config) config = {};
    if (!config.headers) config.headers = {};
    const token = sessionStorage.getItem('vapt_api_token');
    if (token) {
      config.headers['Authorization'] = 'Bearer ' + token;
    }
    return originalFetch(resource, config).then(res => {
      if (res.status === 401) {
        sessionStorage.removeItem('vapt_api_token');
        const newToken = prompt("Authentication required. Enter API Token (SCANNER_API_TOKEN):");
        if (newToken) {
          sessionStorage.setItem('vapt_api_token', newToken);
          config.headers['Authorization'] = 'Bearer ' + newToken;
          return originalFetch(resource, config);
        }
      }
      return res;
    });
  };

  class AuthEventSource {
    constructor(url) {
      this.url = url;
      this.controller = new AbortController();
      this.onmessage = null;
      this.onerror = null;
      this.start();
    }
    async start() {
      try {
        const token = sessionStorage.getItem('vapt_api_token');
        const headers = {};
        if (token) headers['Authorization'] = 'Bearer ' + token;

        const response = await originalFetch(this.url, { headers, signal: this.controller.signal });
        if (!response.ok) {
          if (response.status === 401) sessionStorage.removeItem('vapt_api_token');
          throw new Error('HTTP ' + response.status);
        }
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        while (true) {
          const {done, value} = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, {stream: true});
          const lines = buffer.split('\n\n');
          buffer = lines.pop();
          for (const chunk of lines) {
            if (chunk.startsWith('data: ') && this.onmessage) {
              this.onmessage({ data: chunk.substring(6) });
            }
          }
        }
      } catch (err) {
        if (err.name !== 'AbortError' && this.onerror) {
          this.onerror(err);
        }
      }
    }
    close() {
      this.controller.abort();
    }
  }
  window.EventSource = AuthEventSource;
})();

// All job streams must use the authenticated EventSource replacement installed
// above.  Keeping this small adapter outside the private bootstrap scope avoids
// leaking the implementation class while making a missing/late-loaded helper
// an explicit, recoverable error for callers.
function createAuthenticatedJobStream(url) {
  if (typeof window.EventSource !== 'function') {
    throw new Error('Authenticated SSE helper is unavailable.');
  }
  return new window.EventSource(url);
}

// ─── State ───────────────────────────────────────────────
const state = {
  activeTab: 'subdomain',
  subdomainJob: null,      // { id, domain, startTime, sse }
  dirJob: null,            // { id, domain, startTime, sse }
  aliveFile: null,         // path from last subdomain scan
  aliveFileDomain: null,
  subResults: { alive: [], all: [] },
  dirResults: { findings: [] },
  subElapsedTimer: null,
  dirElapsedTimer: null,
};

// ─── Tab Switching ────────────────────────────────────────
function switchTab(tab) {
  state.activeTab = tab;
  document.getElementById('module-subdomain').classList.toggle('hidden', tab !== 'subdomain');
  document.getElementById('module-dirscan').classList.toggle('hidden', tab !== 'dirscan');
  document.getElementById('tab-subdomain').classList.toggle('active', tab === 'subdomain');
  document.getElementById('tab-dirscan').classList.toggle('active', tab === 'dirscan');
}

// ─── Toast ────────────────────────────────────────────────
function toast(msg, isErr = false) {
  const c = document.getElementById('toast-container');
  const t = document.createElement('div');
  t.className = 'toast' + (isErr ? ' toast-err' : '');
  t.textContent = msg;
  c.appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

// ─── Terminal helpers ─────────────────────────────────────
function termAppend(termId, text) {
  const el = document.getElementById(termId);
  if (!el) return;

  // Remove cursor from last line
  const last = el.querySelector('.cursor-blink');
  if (last) last.classList.remove('cursor-blink');

  const div = document.createElement('div');
  div.className = 't-line';

  const prefix = document.createElement('span');
  prefix.className = 't-prefix';
  prefix.textContent = '›';

  const span = document.createElement('span');
  span.className = 't-text ' + classifyLine(text);
  span.textContent = text;
  span.classList.add('cursor-blink');

  div.appendChild(prefix);
  div.appendChild(span);
  el.appendChild(div);
  el.scrollTop = el.scrollHeight;
}

function classifyLine(line) {
  if (line.includes('[✓]') || line.startsWith('[+]')) return 'ok';
  if (line.startsWith('[!]')) return 'warn';
  if (line.startsWith('[ERROR]') || line.includes('error')) return 'err';
  if (line.startsWith('[*]')) return 'info';
  if (line.includes('EXPOSED')) return 'exposed';
  return '';
}

function el(tag, props = {}, children = []) {
  if (tag === 'a' && props.href !== undefined) {
    if (!SavedResults.link(props.href)) return el('span', {}, props.title === 'Open' ? ['—'] : children);
    props = {...props, rel:'noopener noreferrer'};
  }
  const element = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'className') element.className = v;
    else if (k === 'onclick') element.onclick = v;
    else element.setAttribute(k, v);
  }
  children.forEach(child => {
    if (typeof child === 'string' || typeof child === 'number') {
      element.appendChild(document.createTextNode(child));
    } else if (child) {
      element.appendChild(child);
    }
  });
  return element;
}

function clearTerminal(termId) {
  const el = document.getElementById(termId);
  if (el) el.innerHTML = '';
}

function removeCursor(termId) {
  const el = document.getElementById(termId);
  if (!el) return;
  el.querySelectorAll('.cursor-blink').forEach(e => e.classList.remove('cursor-blink'));
}

// ─── Elapsed Timer ────────────────────────────────────────
function startElapsed(timerKey, statId, startTimeStr) {
  if (state[timerKey]) clearInterval(state[timerKey]);
  const start = startTimeStr ? new Date(startTimeStr).getTime() : Date.now();
  state[timerKey] = setInterval(() => {
    const s = Math.floor((Date.now() - start) / 1000);
    const el = document.getElementById(statId);
    if (timerKey === 'commonElapsedTimer' && SavedResults.selection) return;
    if (el) el.textContent = s < 60 ? `${s}s` : `${Math.floor(s/60)}m${s%60}s`;
  }, 1000);
}

function stopElapsed(timerKey) {
  if (state[timerKey]) { clearInterval(state[timerKey]); state[timerKey] = null; }
}

// ─── Chip animation helpers ───────────────────────────────
const TOOL_CHIPS = ['subfinder','assetfinder','amass','chaos','github','certspotter','anubis'];
const CHIP_KEYWORDS = {
  subfinder:    ['Subfinder'],
  assetfinder:  ['Assetfinder'],
  amass:        ['Amass'],
  chaos:        ['Chaos'],
  github:       ['GitHub'],
  certspotter:  ['certspotter','CertSpotter'],
  anubis:       ['Anubis','anubis'],
};

function resetChips() {
  TOOL_CHIPS.forEach(id => {
    const el = document.getElementById('chip-' + id);
    if (el) el.className = 'chip';
  });
}

function updateChipsFromLine(line) {
  TOOL_CHIPS.forEach(id => {
    const el = document.getElementById('chip-' + id);
    if (!el) return;
    const keywords = CHIP_KEYWORDS[id];
    if (keywords.some(k => line.includes(k))) {
      if (line.startsWith('[*]')) el.className = 'chip running';
      else if (line.startsWith('[+]')) el.className = 'chip done';
      else if (line.startsWith('[!]')) el.className = 'chip skipped';
    }
  });
}

// ─── ═══════════════════════════════════════
//     SUBDOMAIN SCANNER
// ═════════════════════════════════════════
function startSubdomainScan() {
  const domain = document.getElementById('domain-input').value.trim().toLowerCase();
  if (!domain) { toast('Please enter a domain', true); return; }
  if (state.subdomainJob && state.subdomainJob.status === 'running') {
    toast('A scan is already running', true); return;
  }

  // Reset UI
  resetChips();
  clearTerminal('sub-terminal');
  
  // Hide Map, show Terminal
  const mapCard = document.getElementById('sub-map-card');
  if (mapCard) mapCard.style.display = 'none';

  document.getElementById('sub-terminal-card').style.display = 'block';
  document.getElementById('sub-stats-row').style.display = 'grid';
  document.getElementById('sub-results-card').style.display = 'none';
  document.getElementById('stat-total').textContent = '0';
  document.getElementById('stat-alive').textContent = '0';
  document.getElementById('stat-elapsed').textContent = '0s';
  document.getElementById('sub-terminal-title').textContent = `bash — subdomain_finder.sh ${domain}`;
  document.getElementById('sub-badge').textContent = 'RUNNING';
  document.getElementById('sub-badge').className = 'module-badge module-badge--running';
  document.getElementById('start-sub-btn').disabled = true;
  document.getElementById('stop-sub-btn').style.display = 'flex';

  startElapsed('subElapsedTimer', 'stat-elapsed');
  termAppend('sub-terminal', `[*] Initiating subdomain enumeration for: ${domain}`);

  fetch('/api/scan/subdomains', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) { toast(data.error, true); resetSubBtn(); return; }
    state.subdomainJob = { id: data.job_id, domain, status: 'running' };
    streamJob(data.job_id, 'subdomain');
    refreshHistory();
  })
  .catch(e => { toast('Failed to start scan: ' + e.message, true); resetSubBtn(); });
}

function resetSubBtn() {
  document.getElementById('start-sub-btn').disabled = false;
  document.getElementById('stop-sub-btn').style.display = 'none';
  document.getElementById('sub-badge').textContent = 'READY';
  document.getElementById('sub-badge').className = 'module-badge';
  stopElapsed('subElapsedTimer');
}

// ─── ═══════════════════════════════════════
//     DIRECTORY SCANNER
// ═════════════════════════════════════════
let fileSource = 'scan';
let commonFileSource = 'custom';

function selectCommonSource(src) {
  commonFileSource = src;
  document.getElementById('csrc-from-scan').classList.toggle('active', src === 'scan');
  document.getElementById('csrc-custom').classList.toggle('active', src === 'custom');
  document.getElementById('csrc-scan-panel').style.display = src === 'scan' ? 'block' : 'none';
  document.getElementById('csrc-custom-panel').style.display = src === 'custom' ? 'block' : 'none';
}

function selectFileSource(src) {
  fileSource = src;
  document.getElementById('src-from-scan').classList.toggle('active', src === 'scan');
  document.getElementById('src-custom').classList.toggle('active', src === 'custom');
  document.getElementById('src-single').classList.toggle('active', src === 'single');
  document.getElementById('src-scan-panel').style.display = src === 'scan' ? 'block' : 'none';
  document.getElementById('src-custom-panel').style.display = src === 'custom' ? 'block' : 'none';
  document.getElementById('src-single-panel').style.display = src === 'single' ? 'block' : 'none';
}

function startDirScan() {
  let aliveFile = '';
  let targetUrl = '';
  let domain = document.getElementById('dir-domain-label').value.trim() || 'unknown';

  if (fileSource === 'scan') {
    if (!state.aliveFile) { toast('No subdomain scan completed yet. Run subdomain scanner first.', true); return; }
    aliveFile = state.aliveFile;
    if (!domain || domain === 'unknown') domain = state.aliveFileDomain || 'unknown';
  } else if (fileSource === 'custom') {
    aliveFile = document.getElementById('custom-alive-path').value.trim();
    if (!aliveFile) { toast('Please enter the path to alive_subdomains.txt', true); return; }
  } else {
    targetUrl = document.getElementById('dir-target-url').value.trim();
    if (!targetUrl) { toast('Please enter a target URL', true); return; }
    if (!/^(https?:\/\/)?[^\s/]+(?:\/[^\s]*)?$/i.test(targetUrl)) {
      toast('Enter a valid hostname, IP address, or HTTP/HTTPS URL.', true); return;
    }
  }

  if (state.dirJob && state.dirJob.status === 'running') {
    toast('A directory scan is already running', true); return;
  }

  // Reset UI
  clearTerminal('dir-terminal');
  document.getElementById('dir-terminal-card').style.display = 'block';
  document.getElementById('dir-stats-row').style.display = 'grid';
  document.getElementById('dir-results-card').style.display = 'none';
  document.getElementById('dir-stat-scanned').textContent = '0';
  document.getElementById('dir-stat-found').textContent = '0';
  document.getElementById('dir-stat-elapsed').textContent = '0s';
  document.getElementById('dir-terminal-title').textContent = `bash — dir_search.sh`;
  document.getElementById('dir-badge').textContent = 'RUNNING';
  document.getElementById('dir-badge').className = 'module-badge module-badge--running module-badge--orange';
  document.getElementById('start-dir-btn').disabled = true;
  document.getElementById('stop-dir-btn').style.display = 'flex';

  startElapsed('dirElapsedTimer', 'dir-stat-elapsed');
  termAppend('dir-terminal', `[*] Starting Sensitive File Scan against: ${targetUrl || aliveFile}`);

  fetch('/api/scan/directories', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ alive_file: aliveFile, target_url: targetUrl, domain }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) { toast(data.error, true); resetDirBtn(); return; }
    state.dirJob = { id: data.job_id, domain, status: 'running' };
    streamJob(data.job_id, 'dirscan');
    refreshHistory();
  })
  .catch(e => { toast('Failed to start scan: ' + e.message, true); resetDirBtn(); });
}

function resetDirBtn() {
  document.getElementById('start-dir-btn').disabled = false;
  document.getElementById('stop-dir-btn').style.display = 'none';
  document.getElementById('dir-badge').textContent = 'READY';
  document.getElementById('dir-badge').className = 'module-badge module-badge--orange';
  stopElapsed('dirElapsedTimer');
}

// ─── SSE Stream ───────────────────────────────────────────
function streamJob(jobId, type) {
  const termId = type === 'subdomain' ? 'sub-terminal' : 'dir-terminal';
  const sse = new EventSource(`/api/jobs/${jobId}/stream`);
  let scannedCount = 0;
  let foundCount = 0;

  sse.onmessage = (e) => {
    const data = JSON.parse(e.data);

    if (data.error) {
      termAppend(termId, '[ERROR] ' + data.error);
      sse.close(); return;
    }

    if (data.line) {
      termAppend(termId, data.line);
      if (type === 'subdomain') {
        updateChipsFromLine(data.line);
        // Parse live counts
        const aliveMatch = data.line.match(/(\d+) alive domains/i);
        const totalMatch = data.line.match(/Total unique subdomains found: (\d+)/i);
        if (aliveMatch) document.getElementById('stat-alive').textContent = aliveMatch[1];
        if (totalMatch) document.getElementById('stat-total').textContent = totalMatch[1];
      }
      if (type === 'dirscan') {
        if (data.line.includes('[*] Auditing:')) {
          scannedCount++;
          document.getElementById('dir-stat-scanned').textContent = scannedCount;
        }
        if (data.line.includes('EXPOSED')) {
          foundCount++;
          document.getElementById('dir-stat-found').textContent = foundCount;
        }
      }
    }

    if (data.done) {
      removeCursor(termId);
      sse.close();

      if (type === 'subdomain') {
        stopElapsed('subElapsedTimer');
        state.subdomainJob.status = data.status;
        if (data.status === 'completed') {
          document.getElementById('sub-badge').textContent = 'DONE';
          document.getElementById('sub-badge').className = 'module-badge module-badge--done';
          loadSubdomainResults(data.result);
        } else {
          document.getElementById('sub-badge').textContent = data.status === 'stopped' ? 'STOPPED' : 'FAILED';
          document.getElementById('sub-badge').className = 'module-badge module-badge--failed';
          if (data.status !== 'stopped') toast('Scan failed. Check terminal output.', true);
        }
        document.getElementById('start-sub-btn').disabled = false;
        document.getElementById('stop-sub-btn').style.display = 'none';
      }

      if (type === 'dirscan') {
        stopElapsed('dirElapsedTimer');
        state.dirJob.status = data.status;
        if (data.status === 'completed') {
          document.getElementById('dir-badge').textContent = 'DONE';
          document.getElementById('dir-badge').className = 'module-badge module-badge--done';
          loadDirResults(data.result);
        } else {
          document.getElementById('dir-badge').textContent = data.status === 'stopped' ? 'STOPPED' : 'FAILED';
          document.getElementById('dir-badge').className = 'module-badge module-badge--failed';
          if (data.status !== 'stopped') toast('Scan failed. Check terminal output.', true);
        }
        document.getElementById('start-dir-btn').disabled = false;
        document.getElementById('stop-dir-btn').style.display = 'none';
      }

      refreshHistory();
    }
  };

  sse.onerror = () => {
    termAppend(termId, '[ERROR] Connection to server lost.');
    sse.close();
    if (type === 'subdomain') resetSubBtn();
    else resetDirBtn();
  };
}

// ─── Load Subdomain Results ───────────────────────────────
function loadSubdomainResults(result) {
  if (!result || !result.domain) return;

  state.aliveFile = result.alive_file;
  state.aliveFileDomain = result.domain;

  // Update alive file display in dir scanner
  const display = document.getElementById('alive-file-path-display');
  if (display) {
    display.textContent = result.alive_file || 'No alive domains file found';
    display.className = 'alive-file-path' + (result.alive_file ? '' : ' empty');
  }
  const cDisplay = document.getElementById('c-alive-file-path-display');
  if (cDisplay) {
    cDisplay.textContent = result.alive_file || 'No alive domains file found';
    cDisplay.className = 'alive-file-path' + (result.alive_file ? '' : ' empty');
  }
  const labelEl = document.getElementById('dir-domain-label');
  if (labelEl && !labelEl.value) labelEl.value = result.domain;
  const cLabelEl = document.getElementById('common-domain-label');
  if (cLabelEl && !cLabelEl.value) cLabelEl.value = result.domain;

  document.getElementById('stat-total').textContent = result.total_subdomains || 0;
  document.getElementById('stat-alive').textContent = result.alive_count || 0;

  fetch(`/api/results/subdomains/${encodeURIComponent(result.domain)}`)
    .then(r => r.json())
    .then(data => {
      state.subResults = { alive: data.alive || [], all: data.all_subdomains || [] };
      state.subResults._allFile = data.all_file;
      state.subResults._aliveFile = data.alive_file;

      document.getElementById('alive-count-badge').textContent = state.subResults.alive.length;
      document.getElementById('all-count-badge').textContent = state.subResults.all.length;
      document.getElementById('sub-results-card').style.display = 'block';
      renderSubTable('alive');
      toast(`✓ ${state.subResults.alive.length} alive domains found!`);
    })
    .catch(() => {
      document.getElementById('sub-results-card').style.display = 'block';
      toast('Results loaded from terminal output.');
    });
}

// ─── Sub Results Table ────────────────────────────────────
let currentSubTab = 'alive';
function showResultTab(tab) {
  currentSubTab = tab;
  document.getElementById('itab-alive').classList.toggle('active', tab === 'alive');
  document.getElementById('itab-all').classList.toggle('active', tab === 'all');
  renderSubTable(tab);
}

function renderSubTable(tab) {
  const tbody = document.getElementById('results-tbody');
  tbody.innerHTML = '';
  const list = tab === 'alive' ? state.subResults.alive : state.subResults.all;

  if (!list || list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--text-dim);padding:1.5rem;font-family:var(--mono);font-size:0.78rem;">No results</td></tr>`;
    return;
  }

  list.forEach((host, i) => {
    const isAlive = tab === 'alive';
    const url = host.startsWith('http') ? host : `http://${host}`;
    const tr = el('tr', {}, [
      el('td', {className: 'num'}, [i + 1]),
      el('td', {className: 'host'}, [
        el('a', {href: url, target: '_blank', rel: 'noopener'}, [host])
      ]),
      el('td', {}, [
        el('span', {className: `badge ${isAlive ? 'badge-alive' : 'badge-sub'}`}, [isAlive ? 'ALIVE' : 'FOUND'])
      ]),
      el('td', {}, [
        el('a', {href: url, target: '_blank', rel: 'noopener', className: 'btn-icon-only', title: 'Open'}, ['↗'])
      ])
    ]);
    tbody.appendChild(tr);
  });
}

// ─── Authenticated Download Helper ───────────────────────
async function authenticatedDownload(filePath, report) {
  const url = `/api/download?path=${encodeURIComponent(filePath)}`;
  let response;
  try {
    response = await fetch(url); // fetch is patched — injects Authorization header
  } catch (err) {
    if (!report || report === state.commonResults) toast('Download failed: network error', true);
    return;
  }
  if (report && report !== state.commonResults) return;
  if (response.status === 401) {
    // The patched fetch already prompted for a new token on 401;
    // if we still get here the user cancelled — don't download the error JSON.
    toast('Authentication required to download files', true);
    return;
  }
  if (!response.ok) {
    toast('Download failed (server error)', true);
    return;
  }
  let blob;
  try {
    blob = await response.blob();
  } catch {
    if (!report || report === state.commonResults) toast('Download interrupted. Retry.', true);
    return;
  }
  if (report && report !== state.commonResults) return;
  const objectUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  // Derive a safe filename from Content-Disposition or the path itself
  const disposition = response.headers.get('Content-Disposition') || '';
  const fnMatch = disposition.match(/filename[^;=\n]*=(['"]?)([^'"\n;]+)\1/);
  const safeName = fnMatch ? fnMatch[2].replace(/[^\w\-_.]/g, '_') : filePath.split('/').pop().replace(/[^\w\-_.]/g, '_');
  a.href = objectUrl;
  a.download = safeName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(objectUrl);
}

// ─── Download ─────────────────────────────────────────────
function downloadFile(type) {
  const path = type === 'alive' ? state.subResults._aliveFile : state.subResults._allFile;
  if (!path) { toast('File not available', true); return; }
  authenticatedDownload(path);
}

function downloadDirFindings() {
  if (!state.dirResults._outputFile) { toast('No findings file available', true); return; }
  authenticatedDownload(state.dirResults._outputFile);
}

// ─── Pass alive domains to dir scanner ───────────────────
function passToDirectoryScanner() {
  if (!state.aliveFile) { toast('No alive domains file yet', true); return; }
  switchTab('dirscan');
  selectFileSource('scan');
  selectCommonSource('scan');
  toast('Alive domains loaded from subdomain scan ✓');
}

// ─── Load Dir Results ─────────────────────────────────────
function loadDirResults(result) {
  if (!result) return;
  state.dirResults = { findings: result.findings || [], _outputFile: result.output_file };

  document.getElementById('dir-stat-found').textContent = result.total_findings || 0;
  document.getElementById('dir-results-card').style.display = 'block';
  renderFindingsTable(result.findings || []);

  if (result.total_findings > 0) toast(`⚠ ${result.total_findings} exposures found!`, true);
  else toast('✓ Scan complete — no verified exposures found.');
}

function renderFindingsTable(findings) {
  const tbody = document.getElementById('findings-tbody');
  const noMsg = document.getElementById('no-findings-msg');
  tbody.innerHTML = '';

  if (!findings || findings.length === 0) {
    noMsg.style.display = 'flex';
    return;
  }
  noMsg.style.display = 'none';

  findings.forEach((url, i) => {
    const type = guessFileType(url);
    const tr = el('tr', {}, [
      el('td', {className: 'num'}, [i + 1]),
      el('td', {className: 'host'}, [
        el('a', {href: url, target: '_blank', rel: 'noopener'}, [url])
      ]),
      el('td', {}, [
        el('span', {className: 'badge badge-exposed'}, [type])
      ]),
      el('td', {}, [
        el('a', {href: url, target: '_blank', rel: 'noopener', className: 'btn-icon-only', title: 'Open'}, ['↗'])
      ])
    ]);
    tbody.appendChild(tr);
  });
}

function guessFileType(url) {
  if (url.includes('.env'))          return '.ENV';
  if (url.includes('.git'))          return '.GIT';
  if (url.includes('.svn'))          return '.SVN';
  if (url.includes('composer.json')) return 'COMPOSER';
  if (url.includes('package.json'))  return 'PACKAGE';
  if (url.includes('wp-config'))     return 'WP-CONFIG';
  if (url.includes('config.php'))    return 'CONFIG';
  return 'FILE';
}

// ─── Session History ──────────────────────────────────────
function toggleHistory() {
  document.getElementById('history-panel').classList.toggle('open');
  refreshHistory();
}

function refreshHistory() {
  fetch('/api/sessions')
    .then(r => r.json())
    .then(sessions => {
      const list = document.getElementById('history-list');
      if (!sessions.length) {
        list.innerHTML = '<div class="history-empty">No scans yet</div>';
        return;
      }
      list.innerHTML = '';
      sessions.forEach(s => {
        const dt = new Date(s.created_at).toLocaleString();
        const meta = s.type === 'subdomain'
          ? `Alive: ${s.result_summary?.alive_count ?? '—'}`
          : `Findings: ${s.result_summary?.total_findings ?? '—'}`;
        const statusColor = s.status === 'completed' ? 'var(--green)' : s.status === 'failed' ? 'var(--red)' : 'var(--cyan)';
        const canLoad    = s.status === 'completed' || (['commondir', 'hostscan'].includes(s.type) && !s.result_pending && (s.status === 'CANCELLED' || ['partial', 'stopped', 'TIMED_OUT', 'failed'].includes(s.status)));
        const canJump    = s.status === 'running';
        const isClickable = canLoad || canJump;

        const ctaText = canLoad ? 'Click to view results →'
                      : canJump ? 'Click to view live scan →'
                      : '';

        const itemClass = 'history-item' + (isClickable ? ' history-item--clickable' : '');
        const typeText = s.type === 'subdomain' ? '◈ SUBDOMAIN' : s.type === 'commondir' ? '◈ COMMON DIR' : '◉ DIR SCAN';

        const itemEl = el('div', { className: itemClass }, [
          el('div', { className: 'history-item-top' }, [
            el('div', { className: 'history-item-type' }, [typeText]),
            el('div', { className: 'history-item-status', style: `color:${statusColor}` }, [s.result_pending ? 'FINALIZING' : s.status.toUpperCase()])
          ]),
          el('div', { className: 'history-item-domain' }, [s.domain]),
          el('div', { className: 'history-item-meta' }, [`${meta} · ${dt}`])
        ]);
        
        if (isClickable) {
          itemEl.appendChild(el('div', { className: 'history-item-cta' }, [ctaText]));
          itemEl.onclick = () => {
            if (canLoad) loadHistoryItem(s.id, s.type);
            else if (canJump) jumpToRunning(s.id, s.type, s.created_at);
          };
        }
        
        list.appendChild(itemEl);
      });
    })
    .catch(() => {});
}

// ─── Jump to a currently-running scan ────────────────────
window.jumpToRunning = function(jobId, type, createdAt) {
  beginHistorySelection(type);
  if (type === 'subdomain') {
    switchTab('subdomain');
    document.getElementById('sub-terminal-card').style.display = 'block';
    document.getElementById('sub-stats-row').style.display = 'grid';
    document.getElementById('sub-badge').textContent = 'RUNNING';
    document.getElementById('sub-badge').className = 'module-badge module-badge--running';
    document.getElementById('start-sub-btn').disabled = true;
    document.getElementById('stop-sub-btn').style.display = 'flex';
    if (!state.subdomainJob || state.subdomainJob.id !== jobId) {
      document.getElementById('sub-terminal').innerHTML = '';
      state.subdomainJob = { id: jobId, status: 'running' };
      startElapsed('subElapsedTimer', 'stat-elapsed', createdAt);
      streamJob(jobId, 'subdomain');
    }
  } else if (type === 'dirscan') {
    switchTab('dirscan');
    switchDirSubTab('sensitive');
    document.getElementById('dir-terminal-card').style.display = 'block';
    document.getElementById('dir-stats-row').style.display = 'grid';
    document.getElementById('dir-badge').textContent = 'RUNNING';
    document.getElementById('dir-badge').className = 'module-badge module-badge--running module-badge--orange';
    document.getElementById('start-dir-btn').disabled = true;
    document.getElementById('stop-dir-btn').style.display = 'flex';
    if (!state.dirJob || state.dirJob.id !== jobId) {
      document.getElementById('dir-terminal').innerHTML = '';
      state.dirJob = { id: jobId, status: 'running' };
      startElapsed('dirElapsedTimer', 'dir-stat-elapsed', createdAt);
      streamJob(jobId, 'dirscan');
    }
  } else if (type === 'commondir' || type === 'hostscan') {
    switchTab('dirscan');
    switchDirSubTab('common');
    document.getElementById('common-terminal-card').style.display = 'block';
    document.getElementById('common-stats-row').style.display = 'grid';
    document.getElementById('dir-badge').textContent = 'RUNNING';
    document.getElementById('dir-badge').className = 'module-badge module-badge--running module-badge--orange';
    document.getElementById('start-common-btn').disabled = true;
    document.getElementById('stop-common-btn').style.display = 'flex';
    SavedResults.selection = null;
    state.reportJob = null;
    state.commonResults = { findings: [], _outputFile: null };
    document.getElementById('common-results-card').style.display = 'none';
    if (state.commonJob?.id !== jobId || state.commonJob.status !== 'running') {
      document.getElementById('common-terminal').innerHTML = '';
      state.commonJob = { id: jobId, status: 'running' };
      startElapsed('commonElapsedTimer', 'common-stat-elapsed', createdAt);
      streamCommonJob(jobId);
    }
  } else if (type === 'gitdump') {
    switchTab('gitdump');
    document.getElementById('gitdump-terminal-card').style.display = 'block';
    document.getElementById('gitdump-stats-row').style.display = 'grid';
    document.getElementById('gitdump-badge').textContent = 'RUNNING';
    document.getElementById('gitdump-badge').className = 'module-badge module-badge--running';
    document.getElementById('start-gitdump-btn').disabled = true;
    document.getElementById('stop-gitdump-btn').style.display = 'flex';
    if (!state.gitdumpJob || state.gitdumpJob.id !== jobId) {
      document.getElementById('gitdump-terminal').innerHTML = '';
      state.gitdumpJob = { id: jobId, status: 'running' };
      startElapsed('gitdumpElapsedTimer', 'gitdump-stat-elapsed', createdAt);
      streamGitDumpJob(jobId);
    }
  }
  document.getElementById('history-panel').classList.remove('open');
}

// ─── Load history item into UI ───────────────────────────
let historyVersion = 0;
function beginHistorySelection(type) {
  // An outstanding directory response must not take focus or change the
  // shared badge after a different module has been selected.
  if (!['commondir','hostscan'].includes(type) && SavedResults.selection && !state.reportJob) {
    SavedResults.selection = null;
    document.getElementById('common-results-card').style.display = 'none';
  }
  if (type === 'dirscan') switchDirSubTab('sensitive');
  return ++historyVersion;
}

function loadHistoryItem(jobId, type) {
  const version = historyVersion;
  if (type === 'dirscan') {
    state.dirResults = {findings:[]};
    document.getElementById('dir-results-card').style.display = 'none';
  } else if (type === 'subdomain') {
    state.subResults = {alive:[], all:[]};
    document.getElementById('sub-results-card').style.display = 'none';
  }
  toast('Loading results...');

  fetch(`/api/jobs/${jobId}/status`)
    .then(r => r.json())
    .then(job => {
      if (version !== historyVersion) return;
      if (job.error || job.id !== jobId || job.type !== type) throw Error();
      const result = job.result || {};

      if (type === 'subdomain') {
        switchTab('subdomain');
        // Restore state
        state.aliveFile = result.alive_file || null;
        state.aliveFileDomain = result.domain || job.domain;

        // Update alive file display in dir scanner
        const display = document.getElementById('alive-file-path-display');
        if (display && result.alive_file) {
          display.textContent = result.alive_file;
          display.className = 'alive-file-path';
        }
        const labelEl = document.getElementById('dir-domain-label');
        if (labelEl && result.domain) labelEl.value = result.domain;

        let elapsedSub = '—';
        if (job.created_at && job.finished_at) {
          elapsedSub = Math.floor((new Date(job.finished_at) - new Date(job.created_at)) / 1000) + 's';
        }
        document.getElementById('sub-stats-row').style.display = 'grid';
        document.getElementById('stat-total').textContent = result.total_subdomains || 0;
        document.getElementById('stat-alive').textContent = result.alive_count || 0;
        document.getElementById('stat-elapsed').textContent = elapsedSub;

        // Update badge
        document.getElementById('sub-badge').textContent = 'DONE';
        document.getElementById('sub-badge').className = 'module-badge module-badge--done';

        // Fetch and render results
        const domain = result.domain || job.domain;
        fetch(`/api/results/subdomains/${encodeURIComponent(domain)}`)
          .then(r => r.json())
          .then(data => {
            if (version !== historyVersion) return;
            state.subResults = { alive: data.alive || [], all: data.all_subdomains || [] };
            state.subResults._allFile = data.all_file;
            state.subResults._aliveFile = data.alive_file;

            document.getElementById('alive-count-badge').textContent = state.subResults.alive.length;
            document.getElementById('all-count-badge').textContent = state.subResults.all.length;
            document.getElementById('sub-results-card').style.display = 'block';
            document.getElementById('sub-terminal-card').style.display = 'none';
            renderSubTable('alive');
            toast(`✓ Loaded: ${state.subResults.alive.length} alive domains for ${domain}`);

            // Close history panel
            document.getElementById('history-panel').classList.remove('open');
          })
          .catch(() => version === historyVersion && toast('Could not load subdomain list', true));

      } else if (type === 'dirscan') {
        switchTab('dirscan');

        const findings = result.findings || [];
        state.dirResults = { findings, _outputFile: result.output_file };

        let elapsedDir = '—';
        if (job.created_at && job.finished_at) {
          elapsedDir = Math.floor((new Date(job.finished_at) - new Date(job.created_at)) / 1000) + 's';
        }
        // Show stats
        document.getElementById('dir-stats-row').style.display = 'grid';
        document.getElementById('dir-stat-found').textContent = result.total_findings || 0;
        document.getElementById('dir-stat-scanned').textContent = result.hosts_audited || '—';
        document.getElementById('dir-stat-elapsed').textContent = elapsedDir;

        // Update badge
        document.getElementById('dir-badge').textContent = 'DONE';
        document.getElementById('dir-badge').className = 'module-badge module-badge--done';

        // Render findings
        document.getElementById('dir-results-card').style.display = 'block';
        document.getElementById('dir-terminal-card').style.display = 'none';
        renderFindingsTable(findings);

        const count = findings.length;
        toast(count > 0 ? `⚠ Loaded: ${count} verified exposures` : '✓ Loaded: No exposures found');

        // Close history panel
        document.getElementById('history-panel').classList.remove('open');
      }
    })
    .catch(() => version === historyVersion && toast('Could not load report', true));
}

// ─── Stop Scan ───────────────────────────────────────────
function stopScan(type) {
  const jobMap = {
    subdomain: state.subdomainJob,
    dirscan:   state.dirJob,
    commondir: state.commonJob,
  };
  const job = jobMap[type];
  if (!job || !job.id) { toast('No active scan to stop', true); return; }

  fetch(`/api/jobs/${job.id}/stop`, { method: 'POST' })
    .then(r => r.json())
    .then(data => {
      if (data.error) { toast(data.error, true); return; }
      toast('Stop requested. Waiting for final results.');
      // UI reset handled by SSE done event (status=stopped)
    })
    .catch(e => toast('Stop failed: ' + e.message, true));
}

// ─── Dir Sub-Tab Switcher ─────────────────────────────────
function switchDirSubTab(tab) {
  document.getElementById('dirpanel-sensitive').style.display = tab === 'sensitive' ? 'block' : 'none';
  document.getElementById('dirpanel-common').style.display   = tab === 'common'    ? 'block' : 'none';
  document.getElementById('dsubtab-sensitive').classList.toggle('active', tab === 'sensitive');
  document.getElementById('dsubtab-common').classList.toggle('active', tab === 'common');
}

// ─── Start Common Dir Scan ────────────────────────────────
let commonWordlistProfiles = [];

function wordlistStatus(profile) {
  const { enabled, installation, installed, availability } = profile;
  const legacy = !('availability' in profile);
  const declared = ['built-in', 'installed', 'unavailable'].includes(installation);
  const labels = [typeof enabled === 'boolean' ? (enabled ? 'Enabled' : 'Disabled') : 'Enablement unknown',
    declared ? `Declared installation: ${installation}` : 'Installation unspecified'];
  const consistent = typeof profile.id === 'string' && profile.id.trim() !== '' &&
    typeof enabled === 'boolean' && typeof installed === 'boolean' &&
    (declared || (legacy && !('installation' in profile))) &&
    (installation !== 'unavailable' || !installed) &&
    (!installed || (profile.issue == null && (!('entry_count' in profile) ||
      (Number.isSafeInteger(profile.entry_count) && profile.entry_count > 0)))) &&
    (legacy ||
      ['available', 'invalid', 'unavailable'].includes(availability) &&
      installed === (availability === 'available') &&
      (installation !== 'unavailable' || availability === 'unavailable'));
  if (!consistent) {
    labels.push('Invalid or conflicting status — refresh or ask an administrator to check the registry.');
    if (availability === 'unavailable') labels.push('Unavailable');
  } else if (legacy && installed) {
    labels.push('Legacy installation reported · File not verified');
  } else if (availability === 'invalid') {
    labels.push('Invalid — ask an administrator to verify the file and registry entry.');
  } else if (!installed && profile.issue === 'temporary') {
    labels.push('Unavailable — retry or ask an administrator to check access.');
  } else if (!installed) {
    labels.push(installation === 'unavailable' ? 'Unavailable · File not checked' :
      'Unavailable — ask an administrator to check installation and access.');
  } else {
    labels.push('File available and validated');
  }
  const selectable = consistent && enabled && installed;
  return { selectable, ready: selectable && !legacy, text: labels.join(' · ') };
}

function renderCommonWordlistProfiles(profiles, selected = null) {
  const container = document.getElementById('common-wordlist-profiles');
  const summary = document.getElementById('common-wordlist-summary');
  if (!container || !summary) return;
  commonWordlistProfiles = [];
  container.replaceChildren();
  let readyCount = 0;
  profiles.forEach(row => {
    const profile = row && typeof row === 'object' ? row : {};
    const { selectable, ready, text: status } = wordlistStatus(profile);
    if (ready) readyCount++;
    if (selectable) commonWordlistProfiles.push(profile);
    const label = document.createElement('label');
    label.className = 'chip';
    label.style.cssText = 'color:var(--cyan);border-color:rgba(0,212,255,0.3)';
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox'; checkbox.value = profile.id;
    checkbox.disabled = !selectable;
    checkbox.checked = selectable && (selected === null ? profile.id === 'common' : selected.has(profile.id));
    checkbox.title = profile.description || status;
    const name = profile.display_name || profile.id || 'Unknown profile';
    const detail = profile.description ? ` — ${profile.category}: ${profile.description} (${profile.entry_count})` : '';
    label.append(checkbox, document.createTextNode(` ${name}${detail} · ${status}`));
    container.append(label);
  });
  const unverified = commonWordlistProfiles.length - readyCount;
  if (!profiles.length) {
    summary.textContent = '0 configured · 0 ready. Ask an administrator to add profiles, then refresh.';
    return;
  }
  summary.textContent = `${profiles.length} configured · ${readyCount} ready. ` +
    (unverified ? `${unverified} selectable legacy profiles lack file verification.` :
      readyCount ? 'Profiles are checked individually. Combined limits are checked when you submit.' : 'Ask an administrator to check the wordlist configuration.');
}

let wordlistRequest = 0;
let wordlistSelection = null;
let wordlistLoaded = false;
let restoreWordlistFocus = false;

function setWordlistState(state) {
  const button = document.getElementById('common-wordlist-refresh');
  const container = document.getElementById('common-wordlist-profiles');
  const loading = state === 'loading';
  if (loading && !button.disabled) restoreWordlistFocus = document.activeElement === button;
  button.disabled = loading;
  button.textContent = loading ? 'Loading profiles…' : state === 'error' ? 'Retry loading profiles' : 'Refresh profiles';
  container.setAttribute('aria-busy', String(loading));
  if (!loading) {
    container.style.minHeight = '';
    if (restoreWordlistFocus && document.activeElement === document.body) {
      button.focus({preventScroll: true});
    }
    restoreWordlistFocus = false;
  }
}

function clearWordlistRows() {
  const container = document.getElementById('common-wordlist-profiles');
  if (wordlistLoaded) {
    wordlistSelection = new Set(Array.from(container.querySelectorAll('input:checked'), input => input.value));
    wordlistLoaded = false;
  }
  renderCommonWordlistProfiles([]);
}

function showWordlistError(code) {
  if (code !== 'selection') {
    ++wordlistRequest;
    clearWordlistRows();
    setWordlistState('error');
  }
  const summary = document.getElementById('common-wordlist-summary');
  const messages = JSON.parse(summary?.dataset?.errors || '{}');
  const message = Object.prototype.hasOwnProperty.call(messages, code) ? messages[code] :
    'Could not verify wordlists. Check your sign-in and retry. If this continues, ask an administrator to check the registry.';
  if (summary && code !== 'selection') summary.textContent = message;
  return message;
}

async function loadCommonWordlistProfiles() {
  const request = ++wordlistRequest;
  const container = document.getElementById('common-wordlist-profiles');
  container.style.minHeight = container.offsetHeight + 'px';
  setWordlistState('loading');
  clearWordlistRows();
  const summary = document.getElementById('common-wordlist-summary');
  if (summary) summary.textContent = 'Loading wordlist profiles…';
  try {
    const response = await fetch('/api/wordlists/profiles');
    const payload = response.ok ? await response.json() : null;
    if (request !== wordlistRequest) return;
    if (!response.ok || !Array.isArray(payload?.profiles) || 'error' in payload) {
      const code = response.headers.get('X-Configuration-Error');
      showWordlistError(code === 'selection' ? null : code);
      return;
    }
    // An ambiguous ID could restore a selection against conflicting policies.
    const ids = payload.profiles.map(row => row?.id).filter(id => typeof id === 'string' && id.trim());
    if (new Set(ids).size !== ids.length) {
      showWordlistError();
      return;
    }
    renderCommonWordlistProfiles(payload.profiles, wordlistSelection);
    wordlistLoaded = true;
    if (wordlistSelection) {
      const retained = container.querySelectorAll('input:checked').length;
      const removed = wordlistSelection.size - retained;
      if (removed > 0) {
        summary.textContent += ' Cleared ' + removed + ' previously selected profile' +
          (removed === 1 ? '' : 's') + ' (no longer selectable).';
      }
    }
    setWordlistState('ready');
  } catch {
    if (request === wordlistRequest) showWordlistError();
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const refresh = document.getElementById('common-wordlist-refresh');
  refresh.addEventListener('click', () => {
    if (!refresh.disabled) loadCommonWordlistProfiles();
  });
  loadCommonWordlistProfiles();
});

function startCommonDirScan() {
  let targetUrl = '';
  let aliveFile = '';
  let domain = document.getElementById('common-domain-label').value.trim() || 'unknown';

  if (commonFileSource === 'scan') {
    if (!state.aliveFile) { toast('No subdomain scan completed yet.', true); return; }
    aliveFile = state.aliveFile;
    if (!domain || domain === 'unknown') domain = state.aliveFileDomain || 'unknown';
  } else {
    targetUrl = document.getElementById('common-target-url').value.trim();
    if (!targetUrl) { toast('Please enter a target URL', true); return; }
    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
      toast('URL must start with http:// or https://', true); return;
    }
  }

  if (state.commonJob && state.commonJob.status === 'running') {
    toast('A common directory scan is already running', true); return;
  }

  // Derive domain label from URL if custom
  if (commonFileSource === 'custom' && (!domain || domain === 'unknown')) {
    try { domain = new URL(targetUrl).hostname; } catch(e) {}
  }

  const wordlistProfiles = Array.from(document.querySelectorAll('#common-wordlist-profiles input:checked'))
    .map(input => input.value);
  if (!wordlistProfiles.length) { toast('Select at least one wordlist profile', true); return; }
  const selectedProfileMetadata = commonWordlistProfiles.filter(profile => wordlistProfiles.includes(profile.id));
  const selectedEntries = selectedProfileMetadata.reduce((total, profile) => total + profile.entry_count, 0);

  // Reset UI
  clearTerminal('common-terminal');
  document.getElementById('common-terminal-card').style.display = 'block';
  document.getElementById('common-stats-row').style.display = 'grid';
  document.getElementById('common-results-card').style.display = 'none';
  historyVersion++;
  SavedResults.selection = null;
  state.reportJob = null;
  state.commonResults = { findings: [], _outputFile: null };
  const commonStatus = document.getElementById('common-results-status');
  if (commonStatus) commonStatus.textContent = '';
  document.getElementById('common-stat-scanned').textContent = '0';
  document.getElementById('common-stat-found').textContent = '0';
  document.getElementById('common-stat-elapsed').textContent = '0s';
  document.getElementById('hostscan-target-banner').style.display = 'none';
  document.getElementById('common-terminal-title').textContent = `bash — common_dir_scan.sh (${selectedEntries} source entries)`;
  document.getElementById('dir-badge').textContent = 'RUNNING';
  document.getElementById('dir-badge').className = 'module-badge module-badge--running';
  document.getElementById('start-common-btn').disabled = true;
  document.getElementById('stop-common-btn').style.display = 'flex';

  startElapsed('commonElapsedTimer', 'common-stat-elapsed');
  termAppend('common-terminal', `[*] Target: ${targetUrl || aliveFile}`);
  termAppend('common-terminal', `[*] Wordlist profiles: ${wordlistProfiles.join(', ')} (${selectedEntries} source entries) — reporting HTTP 200, 301, 302, and 403 responses`);

  fetch('/api/scan/common-dirs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: targetUrl, domain: domain, alive_file: aliveFile, wordlist_profiles: wordlistProfiles })
  })
  .then(async response => {
    const code = response.headers.get('X-Configuration-Error');
    if (code) {
      toast(showWordlistError(code), true);
      resetCommonBtn();
      return;
    }
    const data = await response.json();
    if (!response.ok || data.error || !data.job_id) {
      const known = ['Invalid URL.', 'Invalid alive_file path.', 'Invalid target domain.',
        'Scanner is busy. Please try again later.', 'url or alive_file is required'];
      toast(known.includes(data.error) ? data.error : showWordlistError(), true);
      resetCommonBtn();
      return;
    }
    state.commonJob = { id: data.job_id, domain, status: 'running' };
    streamCommonJob(data.job_id);
    refreshHistory();
  })
  .catch(() => { toast(showWordlistError(), true); resetCommonBtn(); });
}

function resetCommonBtn() {
  document.getElementById('start-common-btn').disabled = false;
  document.getElementById('stop-common-btn').style.display = 'none';
  document.getElementById('dir-badge').textContent = 'READY';
  document.getElementById('dir-badge').className = 'module-badge module-badge--orange';
  stopElapsed('commonElapsedTimer');
}

// ─── SSE Stream for Common Dir ────────────────────────────
function streamCommonJob(jobId) {
  const sse = new EventSource(`/api/jobs/${jobId}/stream`);
  let scannedCount = 0;
  let foundCount = 0;

  sse.onmessage = (e) => {
    if (state.commonJob?.id !== jobId || SavedResults.terminal.includes(state.commonJob.status)) { sse.close(); return; }
    const data = JSON.parse(e.data);

    if (data.error || (data.id && data.id !== jobId)) { sse.onerror(); return; }

    if (data.line) {
      termAppend('common-terminal', data.line);
      if (data.line.includes('[*] Scanning:')) {
        scannedCount++;
        if (!SavedResults.selection) document.getElementById('common-stat-scanned').textContent = scannedCount;
      }
      if (data.line.includes('[FOUND]')) {
        foundCount++;
        if (!SavedResults.selection) document.getElementById('common-stat-found').textContent = foundCount;
      }
    }

    if (data.done) {
      removeCursor('common-terminal');
      sse.close();
      stopElapsed('commonElapsedTimer');
      state.commonJob.status = data.status;
      if (state.hostscanJob?.id === jobId) state.hostscanJob.status = data.status;
      document.getElementById('start-common-btn').disabled = false;
      document.getElementById('stop-common-btn').style.display = 'none';
      refreshHistory();
      if (SavedResults.selection) return;
      state.reportJob = { id: jobId, status: data.status, created_at: data.created_at,
        finished_at: data.finished_at, report_available: data.report_available };

      if (data.status === 'completed') {
        document.getElementById('dir-badge').textContent = 'DONE';
        document.getElementById('dir-badge').className = 'module-badge module-badge--done';
      } else {
        document.getElementById('dir-badge').textContent = commonScanStatusLabel(data.status);
        document.getElementById('dir-badge').className = 'module-badge module-badge--failed';
      }
      loadCommonDirResults(data.result || {}, data.status);
    }
  };

  sse.onerror = () => {
    termAppend('common-terminal', '[ERROR] Connection to server lost.');
    sse.close();
    if (state.commonJob?.id !== jobId) return;
    if (SavedResults.terminal.includes(state.commonJob.status)) return;
    state.commonJob.status = 'unknown';
    if (state.hostscanJob?.id === jobId) state.hostscanJob.status = 'unknown';
    stopElapsed('commonElapsedTimer');
    document.getElementById('start-common-btn').disabled = false;
    document.getElementById('stop-common-btn').style.display = 'none';
    if (!SavedResults.selection) document.getElementById('dir-badge').textContent = 'STATUS UNKNOWN';
  };
}

// ─── Load Common Dir Results ──────────────────────────────
function commonScanStatusLabel(status) {
  if (status === 'TIMED_OUT') return 'TIMED OUT';
  if (status === 'partial') return 'PARTIAL';
  return String(status || 'UNKNOWN').toUpperCase();
}

function commonScanStatusMessage(status, findingsCount) {
  if (status === 'completed') return `Completed — ${findingsCount} matching path${findingsCount === 1 ? '' : 's'} reported.`;
  const label = commonScanStatusLabel(status);
  if (findingsCount) return `${label} — ${findingsCount} previously collected matching path${findingsCount === 1 ? '' : 's'} remain available below.`;
  return `${label} — scan did not complete and no matching paths were collected.`;
}

function loadCommonDirResults(result, status = 'completed') {
  const safeResult = result && typeof result === 'object' ? result : {};
  const normalized = SavedResults.normalize(safeResult.findings);
  const findings = normalized.rows;
  const malformed = normalized.malformed + (Number.isSafeInteger(safeResult.malformed) && safeResult.malformed > 0 ? safeResult.malformed : 0);
  const hasText = findings.length && state.reportJob?.report_available !== false &&
    typeof safeResult.output_file === 'string' && safeResult.output_file.trim();
  state.commonResults = { findings, valid: !normalized.invalid, _outputFile: hasText ? safeResult.output_file : null };

  document.getElementById('btn-dl-common').disabled = !state.commonResults._outputFile;
  document.getElementById('common-stat-found').textContent = findings.length;
  const statusEl = document.getElementById('common-results-status');
  statusEl.textContent = normalized.invalid ? commonScanStatusLabel(status) + ' — Report data unavailable.'
    : commonScanStatusMessage(status, findings.length) + (malformed ? ' Invalid records skipped: ' + malformed : '');
  document.getElementById('common-results-card').style.display = 'block';
  const job = state.reportJob || {};
  if (findings.length && !hasText) statusEl.textContent += ' Original text report unavailable.';
  const hostMode = job.type === 'hostscan' || safeResult.scan_type === 'hostscan';
  document.getElementById('report-title').textContent = hostMode ? 'Hostname directory report' : 'Common directory report';
  document.getElementById('report-reference').textContent = 'Job ' + (job.id || '—') +
    ' · Created ' + (job.created_at || '—') + ' · Finished ' + (job.finished_at || '—');
  document.getElementById('report-review').hidden = !!normalized.invalid;
  for (const key of ['search','sort','http','size']) document.getElementById('report-' + key).value = '';
  document.getElementById('report-direction').value = '1';
  document.getElementById('report-scope').value = 'all';
  document.getElementById('export-status').textContent = '';
  reviewReport();

  if (SavedResults.selection) return;
  if (findings.length > 0) toast(`📂 ${findings.length} common directories available (${commonScanStatusLabel(status)}).`);
  else if (normalized.invalid || malformed) toast('Some report data could not be read.', true);
  else if (status === 'completed') toast('✓ No common directories found.');
  else toast(`${commonScanStatusLabel(status)} — no matching paths were collected.`, true);
}

function clearReportSearch() {
  const input = document.getElementById('report-search');
  input.value = '';
  reviewReport();
  input.focus();
}

function resetReportFilters() {
  document.getElementById('report-http').value = '';
  document.getElementById('report-size').value = '';
  reviewReport();
}

function reviewReport() {
  const report = state.commonResults;
  const value = key => document.getElementById('report-' + key).value;
  document.getElementById('report-direction').disabled = !value('sort');
  const order = value('sort') + value('direction');
  if (report.order !== order) {
    report.order = order;
    report.ordered = SavedResults.order(report.findings, value('sort'), Number(value('direction')));
  }
  report.matches = SavedResults.match(report.ordered, value('search'), value('http'), value('size'));
  pageReport('first');
}

function pageReport(action) {
  const report = state.commonResults;
  const limit = Number(document.getElementById('report-limit').value);
  const view = SavedResults.page(report, limit, action);
  report.page = view.page;
  report.visible = view.rows;
  const labels = {all:'All stored records', matching:'All matching records', page:'Current page'};
  for (const option of document.getElementById('report-scope').options) {
    option.textContent = labels[option.value] + ' (' + SavedResults.scope(report, option.value).length + ')';
  }
  const range = document.getElementById('report-range');
  range.textContent = 'Page ' + (view.pages ? view.page + 1 : 0) + ' of ' + view.pages +
    ' · Showing ' + (view.rows.length ? view.start + 1 : 0) + '–' + (view.start + view.rows.length) +
    ' · ' + report.matches.length + ' matching · ' + report.findings.length + ' stored';
  const active = document.activeElement;
  for (const key of ['first','prev','next','last']) {
    const button = document.getElementById('page-' + key);
    button.disabled = ['first','prev'].includes(key) ? !view.page : view.page + 1 >= view.pages;
    if (button.disabled && button === active) range.focus({preventScroll:true});
  }
  renderCommonFindingsTable(view.rows, view.start);
}

function renderCommonFindingsTable(findings, offset = 0) {
  const tbody = document.getElementById('common-findings-tbody');
  const noMsg = document.getElementById('common-no-findings-msg');
  tbody.innerHTML = '';
  noMsg.style.display = findings.length ? 'none' : 'flex';
  noMsg.querySelector('span:last-child').textContent = state.commonResults.findings.length ? 'No matches. Clear search or filters.' : 'No readable records in this report.';
  const fragment = document.createDocumentFragment();
  const cell = value => el('td', {}, [value ?? '—']);
  const link = value => value ? el('a', {href:value, target:'_blank'}, [value]) : '—';
  findings.forEach((r, i) => {
    const badge = r.code === 200 ? 'badge-alive' : [301,302].includes(r.code) ? 'badge-redirect'
      : r.code === 403 ? 'badge-exposed' : 'badge-sub';
    fragment.appendChild(el('tr', {}, [
      el('td', {className:'num'}, [offset + i + 1]),
      el('td', {className:'host'}, [link(r.url)]),
      cell(el('span', {className:'badge ' + badge}, [r.code ?? '—'])),
      cell(SavedResults.size(r.length)), cell(r.words), cell(r.lines), cell(r.content_type),
      cell(link(r.redirect)), cell(r.host), cell(r.timestamp),
      cell(el('a', {href:r.url, target:'_blank', className:'btn-icon-only', title:'Open', 'aria-label':'Open in new tab'}, ['↗']))
    ]));
  });
  tbody.appendChild(fragment);
}

async function exportReport(format) {
  const report = state.commonResults;
  const job = state.reportJob;
  const label = document.getElementById('export-status');
  if (!job?.id || !report.visible || report.exporting || !report.valid) return;
  const scope = document.getElementById('report-scope').value;
  const rows = SavedResults.scope(report, scope);
  report.exporting = true;
  label.textContent = 'Checking access…';
  try {
    const response = await fetch('/api/jobs/' + encodeURIComponent(job.id) + '/report-access', {cache:'no-store'});
    const access = await response.json();
    if (report !== state.commonResults) return;
    if (!response.ok || access.id !== job.id || access.status !== job.status) throw Error();
    const file = SavedResults.serialize(job, rows, scope, format);
    const url = URL.createObjectURL(new Blob([file.data], {type:file.mime + ';charset=utf-8'}));
    try {
      const a = document.createElement('a');
      a.href = url;
      a.download = file.name;
      a.click();
    } finally {
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
    label.textContent = '';
  } catch {
    if (report === state.commonResults) label.textContent = 'Export unavailable. Reopen the report and retry.';
  } finally {
    report.exporting = false;
  }
}

function downloadCommonFindings() {
  if (!state.commonResults._outputFile) { toast('No findings file available', true); return; }
  authenticatedDownload(state.commonResults._outputFile, state.commonResults);
}

// ─── Init ─────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  // Allow Enter key in domain input
  document.getElementById('domain-input').addEventListener('keydown', e => {
    if (e.key === 'Enter') startSubdomainScan();
  });

  // Extend state with new fields
  state.commonJob = null;
  state.commonResults = { findings: [] };
  state.commonElapsedTimer = null;

  // Ping server
  fetch('/api/sessions')
    .then(() => {
      document.getElementById('server-dot').style.background = 'var(--green)';
      document.getElementById('server-label').textContent = 'Connected';
    })
    .catch(() => {
      document.getElementById('server-dot').style.background = 'var(--red)';
      document.getElementById('server-label').textContent = 'Offline';
    });

  refreshHistory();
});

// ─── Nuclei Web Vulnerability Scanner ─────────────────────
const _switchBeforeNuclei = window.switchTab;
window.switchTab = function(tab) {
  _switchBeforeNuclei(tab);
  const module = document.getElementById('module-nuclei');
  const button = document.getElementById('tab-nuclei');
  if (module) module.classList.toggle('hidden', tab !== 'nuclei');
  if (button) button.classList.toggle('active', tab === 'nuclei');
  if (tab === 'nuclei') loadNucleiTemplates();
};

let nucleiEventSource = null;
let nucleiJobId = null;
let nucleiReconnectTimer = null;
let nucleiFinishing = false;
let nucleiReconnectAttempt = 0;

function isNucleiTerminalStatus(status) {
  return ['completed', 'failed', 'CANCELLED', 'TIMED_OUT'].includes(status);
}

function clearNucleiReconnect() {
  if (nucleiReconnectTimer) window.clearTimeout(nucleiReconnectTimer);
  nucleiReconnectTimer = null;
}

function nucleiLine(line) {
  const terminal = document.getElementById('nuclei-terminal');
  if (!terminal) return;
  const row = document.createElement('div'); row.textContent = line; terminal.appendChild(row); terminal.scrollTop = terminal.scrollHeight;
}

function importNucleiTargets(source) {
  let values = [];
  state.nucleiVirtualHostMappings = [];
  if (source === 'subdomains' && state.subResults && state.subResults.alive_file) {
    toast('Subdomain results are stored server-side; select targets from the live-host results when available.');
  }
  if (source === 'nmap' && state.ipResults && state.ipResults.result) {
    const hosts = state.ipResults.result.hosts || [];
    hosts.forEach(h => (h.ports || []).forEach(p => { if (['http','https','ssl/http'].includes((p.service || '').toLowerCase())) values.push(`${p.service === 'https' ? 'https' : 'http'}://${h.ip}:${p.port}`); }));
  }
  if (source === 'vhosts' && state.ipResults && state.ipResults.ip) {
    (state.ipResults.candidates || []).filter(c => c.hostname).forEach(c => {
      const scheme = 'http', port = 80;
      values.push(`http://${c.hostname}`);
      state.nucleiVirtualHostMappings.push({
        original_target_ip: state.ipResults.ip, discovered_hostname: c.hostname,
        scheme, port, discovery_source: (c.sources || []).join(',') || 'ip_recon',
        discovery_evidence: {sources: c.sources || [], resolved_ips: c.resolved_ips || []},
        authorization_status: 'authorized', authorized: true
      });
    });
  }
  if (values.length) { document.getElementById('nuclei-targets').value = [...new Set(values)].join('\n'); toast(`Imported ${values.length} web target(s).`); }
}

function startNucleiScan(profile) {
  const targets = document.getElementById('nuclei-targets').value.split(/[\r\n,]+/).map(x => x.trim()).filter(Boolean);
  if (!targets.length) return toast('Enter at least one target.', true);
  if (!document.getElementById('nuclei-authorized').checked) return toast('Confirm authorization before scanning.', true);
  if (nucleiEventSource) nucleiEventSource.close();
  clearNucleiReconnect();
  nucleiFinishing = false;
  nucleiReconnectAttempt = 0;
  document.getElementById('nuclei-terminal-card').style.display = 'block';
  document.getElementById('nuclei-summary-card').style.display = 'none';
  document.getElementById('nuclei-findings-card').style.display = 'none';
  document.getElementById('nuclei-terminal').textContent = '';
  document.getElementById('start-nuclei-btn').disabled = true;
  document.getElementById('stop-nuclei-btn').style.display = 'inline-flex';
  document.getElementById('nuclei-badge').textContent = 'RUNNING';
  document.getElementById('nuclei-badge').className = 'module-badge module-badge--running';
  fetch('/api/nuclei/scan', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({targets, profile, authorized:true, virtual_host_mappings: state.nucleiVirtualHostMappings || []}) })
    .then(r => r.json().then(x => ({ok:r.ok, x}))).then(({ok,x}) => {
      if (!ok) throw new Error(x.error || 'Could not start Nuclei');
      nucleiJobId = x.job_id;
      localStorage.setItem('vapt_nuclei_job_id', nucleiJobId);
      nucleiLine(`[+] Job ${nucleiJobId} started — ${x.profile}`);
      attachNucleiStream(nucleiJobId);
    }).catch(err => { nucleiLine(`[ERROR] ${err.message}`); finishNuclei('FAILED', {}); });
}

function attachNucleiStream(jobId) {
  // This function only attaches to an existing job.  Starting a Nuclei job is
  // deliberately restricted to startNucleiScan's single POST above.
  if (!jobId || jobId !== nucleiJobId || nucleiFinishing) return;
  clearNucleiReconnect();
  if (nucleiEventSource) nucleiEventSource.close();
  try {
    nucleiEventSource = createAuthenticatedJobStream(`/api/jobs/${jobId}/stream`);
  } catch (err) {
    recoverNucleiStream(jobId, err);
    return;
  }
  const source = nucleiEventSource;
  source.onmessage = event => {
    if (source !== nucleiEventSource || nucleiFinishing) return;
    let message;
    try { message = JSON.parse(event.data); }
    catch (_) { nucleiLine('[WARN] Ignored malformed streaming event.'); return; }
    nucleiReconnectAttempt = 0;
    if (message.line) nucleiLine(message.line);
    if (message.error) {
      nucleiLine(`[ERROR] ${message.error}`);
      source.close();
      nucleiEventSource = null;
      recoverNucleiStream(jobId, new Error(message.error));
    } else if (message.done) {
      finishNuclei(message.status, message.result || {});
    }
  };
  source.onerror = error => {
    if (source !== nucleiEventSource || nucleiFinishing) return;
    source.close();
    nucleiEventSource = null;
    recoverNucleiStream(jobId, error);
  };
}

function recoverNucleiStream(jobId, error) {
  if (!jobId || jobId !== nucleiJobId || nucleiFinishing) return;
  nucleiLine(`[WARN] Stream connection interrupted${error && error.message ? `: ${error.message}` : ''}. Checking job status…`);
  // The stream is a browser observer only: never change a backend job's status
  // because this request failed.  Ask the job manager and reconnect to the
  // original id while it remains active.
  fetch(`/api/jobs/${jobId}/status`)
    .then(response => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
    .then(job => {
      if (jobId !== nucleiJobId || nucleiFinishing) return;
      if (isNucleiTerminalStatus(job.status)) {
        finishNuclei(job.status, job.result || {});
        return;
      }
      nucleiReconnectAttempt += 1;
      const delay = Math.min(1000 * (2 ** Math.min(nucleiReconnectAttempt, 4)), 15000);
      nucleiLine(`[+] Job ${jobId} is ${job.status}; reconnecting stream in ${Math.ceil(delay / 1000)}s.`);
      nucleiReconnectTimer = window.setTimeout(() => attachNucleiStream(jobId), delay);
    })
    .catch(statusError => {
      if (jobId !== nucleiJobId || nucleiFinishing) return;
      nucleiReconnectAttempt += 1;
      const delay = Math.min(1000 * (2 ** Math.min(nucleiReconnectAttempt, 4)), 15000);
      nucleiLine(`[WARN] Could not verify job status (${statusError.message}); retrying in ${Math.ceil(delay / 1000)}s.`);
      nucleiReconnectTimer = window.setTimeout(() => attachNucleiStream(jobId), delay);
    });
}

function finishNuclei(status, result) {
  nucleiFinishing = true;
  clearNucleiReconnect();
  if (nucleiEventSource) { nucleiEventSource.close(); nucleiEventSource = null; }
  document.getElementById('start-nuclei-btn').disabled = false;
  document.getElementById('stop-nuclei-btn').style.display = 'none';
  const badge = document.getElementById('nuclei-badge'); badge.textContent = status; badge.className = `module-badge ${status === 'COMPLETED' || status === 'completed' ? 'module-badge--done' : (status === 'CANCELLED' ? 'module-badge--orange' : 'module-badge--failed')}`;
  renderNucleiResult(status, result);
  if (isNucleiTerminalStatus(status)) localStorage.removeItem('vapt_nuclei_job_id');
}

function resumeNucleiJob() {
  const jobId = localStorage.getItem('vapt_nuclei_job_id');
  if (!jobId || nucleiJobId || nucleiFinishing) return;
  fetch(`/api/jobs/${jobId}/status`)
    .then(response => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
    .then(job => {
      if (job.type !== 'nuclei') return;
      nucleiJobId = jobId;
      nucleiFinishing = false;
      document.getElementById('nuclei-terminal-card').style.display = 'block';
      document.getElementById('start-nuclei-btn').disabled = !isNucleiTerminalStatus(job.status);
      document.getElementById('stop-nuclei-btn').style.display = isNucleiTerminalStatus(job.status) ? 'none' : 'inline-flex';
      if (isNucleiTerminalStatus(job.status)) finishNuclei(job.status, job.result || {});
      else { nucleiLine(`[+] Reattached to existing job ${jobId} (${job.status}).`); attachNucleiStream(jobId); }
    })
    .catch(() => localStorage.removeItem('vapt_nuclei_job_id'));
}

document.addEventListener('DOMContentLoaded', resumeNucleiJob);

const _stopScanBeforeNuclei = window.stopScan;
window.stopScan = function(type) {
  if (type === 'nuclei') {
    if (!nucleiJobId || nucleiFinishing) { toast('No active Nuclei scan to stop', true); return; }
    fetch(`/api/nuclei/cancel/${nucleiJobId}`, { method: 'POST' })
      .then(response => response.json())
      .then(data => {
        if (data.error) toast(data.error, true);
        else nucleiLine('[*] Cancellation requested; waiting for Nuclei child processes to terminate.');
      })
      .catch(error => toast('Nuclei cancellation failed: ' + error.message, true));
    return;
  }
  _stopScanBeforeNuclei(type);
};

function renderNucleiResult(status, result) {
  const categories = result.categories || {}; const findings = result.findings || [];
  const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  const techEvidence = result.selection?.technology_evidence || {};
  const validation = result.selection?.validation || {};
  const validationFailures = Object.entries(result.selection?.validation_failures_by_reason || {}).map(([reason, count]) => `${count} × ${reason}`).join(' | ');
  const detectedTech = techEvidence.detected || result.technologies || [];
  const genericHttp = techEvidence.generic_http || [];
  const routes = (result.virtual_host_mappings || []).map((mapping, index) => {
    const health = (result.target_connectivity || [])[index] || {};
    return `${esc(mapping.original_target_ip)} → ${esc(mapping.discovered_hostname)}:${esc(mapping.port)}; Host routing ${esc(health.host_header_routing ? 'verified' : 'failed')}; SNI ${esc(health.tls_sni ?? 'not applicable')}; HTTP ${esc(health.status_code ?? 'unknown')}`;
  }).join('<br>');
  let html = `<p><strong>Overall status:</strong> ${status}</p><p><strong>Targets:</strong> ${(result.targets || []).join(', ')}</p>${routes ? `<p><strong>Virtual-host routing:</strong><br>${routes}<br><strong>Actual scan target:</strong> logical hostname through the job-scoped IP-pinning proxy</p>` : ''}<p><strong>Technology evidence used:</strong> ${detectedTech.length ? esc(detectedTech.join(', ')) : 'none detected'}; inferred: ${techEvidence.inferred?.length ? esc(techEvidence.inferred.join(', ')) : 'none'}; generic HTTP observations: ${genericHttp.length}</p><p><strong>Validation progress:</strong> ${result.selection?.candidate_count ?? 0} candidates; ${result.selection?.candidates_filtered_by_applicability ?? 0} applicable; ${(result.selection?.selected_before_validation || []).length} selected${result.selection?.web_budget ? ` (budget ${result.selection.web_budget}; ${(result.selection.budget_excluded || []).length} excluded)` : ''}; ${validation.validated ?? 0} validated; ${validation.validation_failures ?? 0} failures; ${validation.cache_hits ?? 0} cache hits; batch ${validation.batches_completed ?? 0}/${validation.batches_total ?? 0}${validationFailures ? `<br><small>Validation failures: ${esc(validationFailures)}</small>` : ''}</p>`;
  for (const [key, stage] of Object.entries(categories)) {
    const evidence = stage.execution_evidence || {};
    const execution = `${stage.execution_status || 'UNKNOWN'}: actually executed ${stage.actually_executed ?? 'UNKNOWN'}${stage.verified_executed ? ` (${stage.verified_executed} verified by matches)` : ''}; ${evidence.signed_templates_reported == null ? 'signed count unavailable' : `${evidence.signed_templates_reported} signed reported by Nuclei`}; ${stage.loaded_by_nuclei == null ? 'loaded count unavailable' : `${stage.loaded_by_nuclei} loaded (not execution proof)`}`;
    const skipped = (stage.skipped || []).slice(0, 4).map(x => `${x.id}: ${x.reason}`).join(' | ');
    const missing = (stage.missing_templates || []).map(x => `${x.id || 'unknown template'}: ${x.reason}`).join(' | ');
    const cveCount = key === 'cve' ? `, ${stage.cve_classified_count ?? 0} CVE-classified` : '';
    const skipSummary = Object.entries(stage.skipped_by_reason || {}).slice(0, 3).map(([reason, count]) => `${count} × ${reason}`).join(' | ');
    html += `<div class="nuclei-stage"><strong>${esc(key.toUpperCase())}</strong> — ${esc(stage.status)}: ${stage.discovered_count ?? (stage.discovered || stage.candidate_templates || []).length} discovered${cveCount}, ${(stage.selected || []).length} selected, ${stage.validated ?? (stage.selected || []).length} validated, ${stage.passed_to_nuclei ?? (stage.selected || []).length} passed to Nuclei, ${stage.loaded_by_nuclei == null ? 'loaded UNKNOWN' : `${stage.loaded_by_nuclei} loaded`}, ${esc(execution)}, ${(stage.findings || []).length} grouped findings, ${stage.runtime_errors || 0} runtime errors; elapsed ${stage.elapsed_seconds ?? 'unknown'}s, remaining ${stage.remaining_seconds ?? 'unknown'}s, requests unavailable${stage.message ? ` — ${esc(stage.message)}` : ''}${skipSummary ? `<br><small>Skip reasons: ${esc(skipSummary)}</small>` : ''}${skipped ? `<br><small>Examples: ${esc(skipped)}</small>` : ''}${missing ? `<br><small>Missing: ${esc(missing)}</small>` : ''}</div>`;
  }
  if (status === 'CANCELLED') html += '<p>Nuclei scan cancelled by user.</p>';
  else if (status === 'TIMED_OUT') html += '<p>Assessment timed out. Findings and diagnostics collected before termination are preserved; this was not a complete assessment.</p>';
  else if (status === 'completed' || status === 'COMPLETED') html += findings.length ? '<p>Selected templates returned the findings below. Matches require validation.</p>' : '<p>Assessment completed. No findings were returned by the selected templates. This does not establish that the target is vulnerability-free.</p>';
  document.getElementById('nuclei-summary').innerHTML = html; document.getElementById('nuclei-summary-card').style.display = 'block';
  if (findings.length) { document.getElementById('nuclei-findings').innerHTML = `<table class="results-table"><thead><tr><th>Severity</th><th>Finding</th><th>Template</th><th>Target</th><th>Category</th><th>Occurrences</th><th>Evidence/details</th></tr></thead><tbody>${findings.map(f => `<tr><td>${esc(f.severity || 'unknown')}</td><td>${esc(f.name || '')}</td><td>${esc(f.template_id || '')}</td><td>${esc(f.matched_at || f.target || '')}</td><td>${esc(f.category || '')}</td><td>${f.occurrences || 1}</td><td><code>${esc((f.details || f.extracted_results || []).map(x => typeof x === 'string' ? x : (x.header || x.evidence || JSON.stringify(x))).join(', ') || '—')}</code></td></tr>`).join('')}</tbody></table>`; document.getElementById('nuclei-findings-card').style.display = 'block'; }
}

function uploadNucleiTemplate() {
  const input = document.getElementById('nuclei-template-file'); if (!input.files.length) return toast('Choose a YAML template first.', true);
  const fd = new FormData(); fd.append('template', input.files[0]);
  fetch('/api/nuclei/templates/upload', {method:'POST', body:fd})
    .then(async response => {
      if (!response.ok || (await response.json()).approval_required !== true) throw new Error();
      toast('Template uploaded; approval is required.');
      loadNucleiTemplates();
    })
    .catch(() => toast('Upload failed. Check the template format, size and your access.', true));
}
let catalogRequest = 0;

const approvalLabels = {
  approved: 'Approved', not_approved: 'Not approved', disabled: 'Disabled',
  unavailable: 'Approval unavailable', invalid: 'Invalid configuration'
};

function customApprovalState(item) {
  const status = item.approval_status;
  if (!status) return 'unavailable';
  if (status === 'invalid' || item.unsafe_reason) return 'invalid';
  if (status === 'unavailable') return 'unavailable';
  if (status === 'not_approved' && item.approved === false) return 'not_approved';
  if (status === 'disabled' && item.enabled === false) return 'disabled';
  // Only the backend can grant approval. Reject inconsistent wire data.
  if (status === 'approved' && item.approved === true && item.enabled === true &&
      item.unsafe_reason === null && item.approval_issue == null &&
      typeof item.sha256 === 'string' && /^[a-f0-9]{64}$/.test(item.sha256) &&
      item.approval_hash === item.sha256) return 'approved';
  return 'invalid';
}

async function loadNucleiTemplates() {
  const request = ++catalogRequest;
  const status = document.getElementById('nuclei-template-status');
  const list = document.getElementById('nuclei-template-list');
  list.replaceChildren();
  list.setAttribute('aria-busy', 'true');
  status.textContent = 'Checking template approvals…';
  try {
    // The count and rows must come from the same approval snapshot.
    const response = await fetch('/api/nuclei/templates', {cache:'no-store'});
    if (!response.ok) throw new Error();
    const catalog = await response.json();
    if (request !== catalogRequest) return;
    if (!Array.isArray(catalog.templates) || 'error' in catalog) throw new Error();
    const rows = catalog.templates.filter(item => item.source === 'custom');
    const ids = new Set();
    let approved = 0;
    for (const item of rows) {
      if (typeof item.id !== 'string' || !item.id.trim() || ids.has(item.id)) throw new Error();
      ids.add(item.id);
      const approval = customApprovalState(item);
      if (approval === 'approved') approved++;
      const row = document.createElement('div');
      row.className = 'nuclei-template-row';
      const id = document.createElement('code');
      id.textContent = item.id;
      row.append(id, ' · ', String(item.name || item.id), ' · ', approvalLabels[approval]);
      for (const action of ['approve', 'delete']) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn-secondary';
        button.textContent = action === 'approve' ? 'Approve' : 'Delete';
        button.setAttribute('aria-label', button.textContent + ' ' + item.id);
        button.disabled = action === 'approve' && !(approval === 'not_approved' ||
          (approval === 'unavailable' && item.approval_status === 'unavailable' &&
           item.approval_issue === 'missing' && item.approved === false && item.enabled === false));
        button.addEventListener('click', () => nucleiTemplateAction(action, item.id));
        row.append(button);
      }
      list.append(row);
    }
    if (!rows.length) list.textContent = 'No custom templates uploaded.';
    const commit = catalog.official_template_commit;
    const ref = catalog.official_template_ref || 'unknown';
    const verified = catalog.official_template_provenance_verified === true;
    status.textContent = `Official templates: ${ref}${commit ? ' (' + commit.slice(0, 12) + ')' : ''} · provenance ${verified ? 'verified' : 'unverified'} · approved custom: ${approved}`;
  } catch {
    if (request !== catalogRequest) return;
    list.replaceChildren();
    status.textContent = 'Approval unavailable. Check your sign-in and refresh the catalog.';
  } finally {
    if (request === catalogRequest) list.setAttribute('aria-busy', 'false');
  }
}

async function nucleiTemplateAction(action, id) {
  try {
    const response = await fetch(`/api/nuclei/templates/${action}`, {
      method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id})
    });
    if (!response.ok || (await response.json()).ok !== true) throw new Error();
  } catch {
    toast('Template update failed. Check your access and the configuration.', true);
  }
  loadNucleiTemplates();
}

// ─── Patch: sync common alive file display when subdomain scan completes ──
const _origLoadSubResults = loadSubdomainResults;
// Override to also update common panel
window.loadSubdomainResults = function(result) {
  _origLoadSubResults(result);
  const el = document.getElementById('common-alive-file-path-display');
  if (el && result && result.alive_file) {
    el.textContent = result.alive_file;
    el.className = 'alive-file-path';
  }
  const lbl = document.getElementById('common-domain-label');
  if (lbl && result && result.domain && !lbl.value) lbl.value = result.domain;
};

// ─── Patch: history item restore for commondir type ──────
const _origLoadHistoryItem = loadHistoryItem;
window.loadHistoryItem = function(jobId, type) {
  if (!['commondir','hostscan'].includes(type)) return _origLoadHistoryItem(jobId, type);
  switchTab('dirscan');
  switchDirSubTab('common');
  document.getElementById('history-panel').classList.remove('open');
  document.getElementById('common-terminal-card').style.display = 'none';
  document.getElementById('hostscan-target-banner').style.display = 'none';
  return SavedResults.select(jobId, type, fetch, (message, job) => {
    state.reportJob = job && { id: job.id, type: job.type, status: job.status,
      created_at: job.created_at, finished_at: job.finished_at, report_available: job.report_available };
    if (job && state.commonJob?.id === jobId) {
      state.commonJob.status = job.status;
      if (state.hostscanJob?.id === jobId) state.hostscanJob.status = job.status;
      stopElapsed('commonElapsedTimer');
      document.getElementById('start-common-btn').disabled = false;
      document.getElementById('stop-common-btn').style.display = 'none';
    }
    document.getElementById('report-title').textContent = 'Directory report';
    document.getElementById('report-reference').textContent = '';
    document.getElementById('report-review').hidden = true;
    state.commonResults = { findings: [], _outputFile: null };
    document.getElementById('common-results-card').style.display = 'block';
    document.getElementById('common-stats-row').style.display = job ? 'grid' : 'none';
    for (const name of ['found','scanned','elapsed']) {
      document.getElementById('common-stat-' + name).textContent = '—';
    }
    const badge = document.getElementById('dir-badge');
    badge.textContent = job ? commonScanStatusLabel(job.status) : '—';
    badge.className = 'module-badge';
    document.getElementById('common-results-status').textContent = message;
    document.getElementById('common-findings-tbody').replaceChildren();
    document.getElementById('common-no-findings-msg').style.display = 'none';
    document.getElementById('btn-dl-common').disabled = true;
    if (job) loadCommonDirResults(job.result || {}, job.status);
    else document.getElementById('common-results-status').focus();
  });
};

// ─── Map Interaction & State Domains Panel ─────────────────
let currentStateDomains = null;

window.renderDomainList = function(domains, containerId, query = '') {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.innerHTML = '';
  
  let matchCount = 0;
  domains.forEach(d => {
    if (query && !d.toLowerCase().includes(query.toLowerCase())) return;
    matchCount++;
    const div = el('div', { className: 'domain-chip' }, [
      el('span', { className: 'domain-chip-name', onclick: () => fillTargetDomain(d) }, [d]),
      el('div', { className: 'domain-chip-actions' }, [
        el('button', { className: 'copy-btn', onclick: (e) => copyToClipboard(d, e.target), title: 'Copy' }, ['📋 Copy'])
      ])
    ]);
    container.appendChild(div);
  });
  
  if (matchCount === 0) {
    container.innerHTML = '<span style="color:var(--text-muted);font-size:0.8rem;padding:0.5rem">No matching domains found.</span>';
  }
}

window.filterStateDomains = function() {
  const query = document.getElementById('panel-domain-search').value;
  if (!currentStateDomains) return;
  if (currentStateDomains.primary) renderDomainList(currentStateDomains.primary, 'primary-domains-list', query);
  if (currentStateDomains.secondary) renderDomainList(currentStateDomains.secondary, 'secondary-domains-list', query);
}

window.fillTargetDomain = function(domain) {
  const input = document.getElementById('domain-input');
  if (input) {
    input.value = domain;
    input.style.transition = 'background 0.2s ease, box-shadow 0.2s ease';
    input.style.backgroundColor = 'rgba(0, 255, 140, 0.2)';
    input.style.boxShadow = '0 0 10px rgba(0, 255, 140, 0.5)';
    setTimeout(() => {
      input.style.backgroundColor = '';
      input.style.boxShadow = '';
    }, 400);
  }
}

window.copyToClipboard = function(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.innerHTML;
    btn.innerHTML = '✔ Copied';
    setTimeout(() => btn.innerHTML = orig, 1500);
  });
}

function openStatePanel(stateName) {
  const data = window.STATE_DOMAINS && window.STATE_DOMAINS[stateName];
  if (!data) {
    toast(`No domains configured for ${stateName}`, false);
    return;
  }
  
  document.getElementById('panel-state-name').textContent = stateName;
  document.getElementById('panel-state-capital').textContent = 'Capital: ' + data.capital;
  
  currentStateDomains = data;
  document.getElementById('panel-domain-search').value = '';
  
  const secGroup = document.getElementById('secondary-domains-group');
  if (data.secondary && data.secondary.length > 0) {
    secGroup.style.display = 'block';
  } else {
    secGroup.style.display = 'none';
  }
  
  filterStateDomains();
  
  const panel = document.getElementById('state-domains-panel');
  panel.style.display = 'flex';
  
  // Re-trigger animation
  panel.style.animation = 'none';
  panel.offsetHeight; 
  panel.style.animation = 'slideInRight 0.3s ease';
}

document.addEventListener('DOMContentLoaded', () => {
  const mapTooltip = document.getElementById('map-tooltip');
  const indiaMapContainer = document.getElementById('india-map-container');
  
  if (indiaMapContainer && mapTooltip) {
    const initMap = () => {
      const paths = indiaMapContainer.querySelectorAll('path');
      paths.forEach(path => {
        path.addEventListener('mouseenter', (e) => {
          let stateName = path.getAttribute('aria-label') || path.getAttribute('title') || path.getAttribute('id');
          if (stateName) {
            stateName = stateName.replace('IN-', '').replace(/-/g, ' ');
            mapTooltip.textContent = stateName;
            mapTooltip.style.opacity = '1';
          }
        });
        path.addEventListener('mouseleave', () => {
          mapTooltip.style.opacity = '0';
        });
        path.addEventListener('click', (e) => {
          let stateName = path.getAttribute('aria-label') || path.getAttribute('title') || path.getAttribute('id');
          if (stateName) {
            stateName = stateName.replace('IN-', '').replace(/-/g, ' ');
            openStatePanel(stateName);
          }
        });
      });
    };
    initMap();
  }
});

/* =========================================================
   NMAP / NSE IP TARGET INTEGRATION
   ========================================================= */
state.nmapJob = null;
state.nmapResults = null;
state.nmapElapsedTimer = null;
state.nmapProfileMetadata = null;

function updateNmapPortDescription() {
  const profile = document.getElementById('nmap-scan-profile')?.value;
  const requested = (document.getElementById('nmap-ports-input')?.value || '').trim();
  const output = document.getElementById('nmap-effective-ports');
  if (!output) return;
  if (profile === 'full') output.textContent = '1–65535 TCP (Full Port Range)';
  else if (!requested || requested === 'quick') output.textContent = state.nmapProfileMetadata?.quick_port_description || '33 Common TCP Ports (Profile Default)';
  else output.textContent = requested;
}

function renderNmapRecommendations(scripts) {
  const box = document.getElementById('nmap-recommended-scripts');
  if (!box) return;
  box.innerHTML = '';
  (scripts || []).forEach(script => {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.textContent = script;
    box.appendChild(chip);
  });
}

function loadNmapMetadata() {
  fetch('/api/ip/nmap/profiles')
    .then(r => r.json())
    .then(data => { state.nmapProfileMetadata = data; updateNmapPortDescription(); })
    .catch(() => updateNmapPortDescription());
  fetch('/api/ip/nmap/scripts')
    .then(r => r.json())
    .then(data => {
      const badge = document.getElementById('nmap-availability');
      if (!badge) return;
      if (data.available && data.script_database_available && data.default_script_help_available) {
        badge.textContent = 'Nmap + NSE READY';
        badge.className = 'badge badge-alive';
      } else {
        badge.textContent = 'Nmap UNAVAILABLE';
        badge.className = 'badge badge-dead';
      }
    })
    .catch(() => {
      const badge = document.getElementById('nmap-availability');
      if (badge) { badge.textContent = 'Nmap CHECK FAILED'; badge.className = 'badge badge-dead'; }
    });
  fetch('/api/ip/nmap/recommend', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ services: [] }) })
    .then(r => r.json()).then(data => renderNmapRecommendations(data.scripts || [])).catch(() => {});
}

function startNmapScan() {
  const ip = (document.getElementById('ip-target-input').value || '').trim();
  const scanProfile = document.getElementById('nmap-scan-profile').value;
  const nseProfile = document.getElementById('nmap-nse-profile').value;
  const ports = (document.getElementById('nmap-ports-input').value || '').trim();
  const custom = (document.getElementById('nmap-custom-scripts').value || '')
    .split(',').map(s => s.trim()).filter(Boolean);
  const serviceHints = (state.nmapResults && state.nmapResults.parsed && state.nmapResults.parsed.hosts)
    ? state.nmapResults.parsed.hosts.flatMap(h => (h.ports || []).map(p => `${p.port} ${p.service} ${p.product}`))
    : [];
  if (!ip) { toast('Please enter a target IP address first', true); return; }
  if (state.nmapJob && ['pending', 'running'].includes(state.nmapJob.status)) { toast('An Nmap scan is already running', true); return; }
  document.getElementById('nmap-terminal-card').style.display = 'block';
  document.getElementById('nmap-results-card').style.display = 'none';
  document.getElementById('start-nmap-btn').disabled = true;
  document.getElementById('stop-nmap-btn').style.display = 'flex';
  clearTerminal('nmap-terminal');
  document.getElementById('nmap-terminal-title').textContent = `nmap — ${scanProfile} / ${nseProfile}`;
  termAppend('nmap-terminal', `[*] Preparing ${scanProfile} scan for ${ip}`);
  fetch('/api/ip/nmap/scan', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ ip, scan_profile: scanProfile, nse_profile: nseProfile, ports, custom_scripts: custom, service_hints: serviceHints }),
  }).then(r => r.json()).then(data => {
    if (data.error) { toast(data.error, true); resetNmapBtn(); return; }
    if (data.port_description) {
      const display = document.getElementById('nmap-effective-ports');
      if (display) display.textContent = data.port_description;
    }
    state.nmapJob = { id: data.job_id, ip, status: 'running' };
    startElapsed('nmapElapsedTimer', 'ip-stat-elapsed');
    streamNmapJob(data.job_id);
    refreshHistory();
  }).catch(e => { toast('Failed to start Nmap: ' + e.message, true); resetNmapBtn(); });
}

function streamNmapJob(jobId) {
  const sse = new EventSource(`/api/jobs/${jobId}/stream`);
  sse.onmessage = event => {
    const data = JSON.parse(event.data);
    if (data.error) { termAppend('nmap-terminal', '[ERROR] ' + data.error); sse.close(); return; }
    if (data.line) termAppend('nmap-terminal', data.line);
    if (data.done) {
      sse.close();
      stopElapsed('nmapElapsedTimer');
      if (state.nmapJob) state.nmapJob.status = data.status;
      resetNmapBtn(data.status);
      if (data.result) renderNmapAssessment(data.result, data.status);
      if (data.result && data.result.parsed) renderNmapResults(data.result, data.status);
      if (data.status === 'CANCELLED') {
        toast('Nmap scan cancelled by user.');
      } else if (data.status === 'TIMED_OUT') {
        toast('Nmap scan timed out.', true);
      } else if (data.status !== 'completed') {
        toast('Nmap scan did not complete successfully.', true);
      }
    }
  };
  sse.onerror = () => {};
}

function resetNmapBtn(status) {
  document.getElementById('start-nmap-btn').disabled = false;
  document.getElementById('stop-nmap-btn').style.display = 'none';
  if (status) {
    const badge = document.getElementById('nmap-result-status');
    if (badge) {
      badge.textContent = status.toUpperCase();
      badge.className = 'badge ' + (status === 'completed' ? 'badge-alive' : status === 'CANCELLED' ? 'badge-sub' : 'badge-dead');
    }
  }
}

function renderNmapAssessment(result, status) {
  const box = document.getElementById('nmap-assessment-summary');
  if (!box) return;
  const assessment = result.assessment;
  const execution = result.nse_execution;
  if (!assessment && !execution) { box.style.display = 'none'; return; }
  box.innerHTML = '';
  box.style.display = 'block';
  const heading = document.createElement('h3');
  heading.textContent = assessment ? 'Vulnerability Assessment Summary' : 'NSE Execution Summary';
  box.appendChild(heading);

  if (!assessment) {
    const addExecutionList = (title, entries) => {
      if (!entries?.length) return;
      const h = document.createElement('h3'); h.textContent = title; box.appendChild(h);
      const ul = document.createElement('ul');
      entries.forEach(entry => { const li = document.createElement('li'); li.textContent = typeof entry === 'string' ? entry : `${entry.script_id}: ${entry.reason}`; ul.appendChild(li); });
      box.appendChild(ul);
    };
    addExecutionList('Requested Scripts', execution.requested_scripts);
    addExecutionList('Scripts With XML Output', execution.scripts_with_xml_output);
    addExecutionList('Scripts Without Reportable XML Output', execution.scripts_without_reportable_output);
    addExecutionList('Skipped Scripts', execution.skipped_scripts);
    addExecutionList('Timed-Out Scripts', execution.timed_out_scripts);
    addExecutionList('Failed Scripts', execution.failed_scripts);
    return;
  }

  const message = document.createElement('div');
  if (status === 'CANCELLED') {
    message.className = 'nmap-summary-warning';
    message.textContent = 'Nmap scan cancelled by user.';
  } else if (status === 'TIMED_OUT') {
    message.className = 'nmap-summary-warning';
    message.textContent = assessment.timed_out_scripts?.length
      ? `NSE checks timed out: ${assessment.timed_out_scripts.join(', ')}. The assessment did not complete successfully.`
      : 'NSE checks timed out. The assessment did not complete successfully.';
  } else if (status === 'failed') {
    message.className = 'nmap-summary-danger';
    message.textContent = 'Nmap execution error. The vulnerability assessment did not complete.';
  } else if (!assessment.selected_scripts.length) {
    message.className = 'nmap-summary-warning';
    message.textContent = 'No compatible vulnerability checks were selected because the discovered services did not match the available script requirements.';
  } else if (!assessment.vulnerability_findings.length) {
    message.className = 'nmap-summary-ok';
    message.textContent = 'NSE checks completed. No vulnerability findings were reported by the selected scripts. This does not establish that the target is vulnerability-free.';
  } else {
    message.className = 'nmap-summary-danger';
    message.textContent = `${assessment.vulnerability_findings.length} potential vulnerability finding(s) reported by NSE.`;
  }
  box.appendChild(message);

  const addList = (title, entries, formatter, className = '') => {
    if (!entries || !entries.length) return;
    const h = document.createElement('h3'); h.textContent = title; box.appendChild(h);
    const ul = document.createElement('ul'); if (className) ul.className = className;
    entries.forEach(entry => { const li = document.createElement('li'); li.textContent = formatter(entry); ul.appendChild(li); });
    box.appendChild(ul);
  };
  addList('Detected Services', assessment.detected_services, s => `${s.ip || 'host'}:${s.port || '?'} ${s.service || 'unknown'} ${s.product || ''} ${s.version || ''}`.trim());
  addList('Selected NSE Scripts', assessment.selected_scripts, s => s);
  addList('Skipped Scripts', assessment.skipped_scripts, s => `${s.script_id}: ${s.reason}`);
  addList('Scripts With Returned Output', assessment.executed_scripts, s => s);
  addList('Selected Scripts Without Returned Output', assessment.scripts_without_output, s => s);
  addList('Timed-Out Scripts', assessment.timed_out_scripts, s => s, 'nmap-summary-warning');
  addList('Failed Scripts', assessment.failed_scripts, s => s, 'nmap-summary-danger');
  addList('Informational / Configuration Output', assessment.informational_results, s => `${s.script_id} on ${s.port == null ? 'host' : 'port ' + s.port}: ${s.result || 'output returned'}`);
  addList('Potential Vulnerability Findings', assessment.vulnerability_findings, s => `${s.script_id} on ${s.port == null ? 'host' : 'port ' + s.port}: ${s.result || 'output returned'}`, 'nmap-summary-danger');
}

function renderNmapResults(result, status) {
  const parsed = result.parsed || {};
  const hosts = parsed.hosts || [];
  const ports = hosts.flatMap(h => h.ports || []);
  const scripts = hosts.flatMap(h => h.nse || []);
  const portBody = document.getElementById('nmap-ports-tbody');
  const nseBody = document.getElementById('nmap-nse-tbody');
  const summary = document.getElementById('nmap-scan-summary');
  portBody.innerHTML = '';
  nseBody.innerHTML = '';
  ports.forEach(p => {
    const tr = document.createElement('tr');
    [p.port, p.protocol, p.state, p.service, p.product, p.version].forEach(value => { const td = document.createElement('td'); td.textContent = value || '—'; tr.appendChild(td); });
    portBody.appendChild(tr);
  });
  scripts.forEach(s => {
    const tr = document.createElement('tr');
    [s.port == null ? 'host' : s.port, s.script_id, s.result, s.classification].forEach(value => { const td = document.createElement('td'); td.textContent = value || '—'; tr.appendChild(td); });
    nseBody.appendChild(tr);
  });
  if (!ports.length) { const tr = document.createElement('tr'); tr.innerHTML = '<td colspan="6">No ports were reported by Nmap.</td>'; portBody.appendChild(tr); }
  if (!scripts.length) { const tr = document.createElement('tr'); tr.innerHTML = '<td colspan="4">No NSE output was reported.</td>'; nseBody.appendChild(tr); }
  if (summary) {
    const counts = parsed.port_state_counts || {};
    const countText = ['open', 'closed', 'filtered', 'open|filtered', 'unfiltered']
      .filter(state => counts[state] != null).map(state => `${counts[state]} ${state}`).join(' · ') || 'No individual port states reported';
    const host = hosts[0] || {};
    const reachability = host.reachability === 'inconclusive'
      ? 'Inconclusive (Nmap was run with -Pn / user-set host state)'
      : (host.reachability || host.status || 'unknown');
    summary.innerHTML = '';
    const line = document.createElement('div');
    line.textContent = `Target: ${result.target_ip || host.ip || 'unknown'} · Profile: ${result.scan_profile || 'unknown'} · Ports: ${result.port_description || result.ports || 'unknown'} · NSE: ${result.nse_profile || 'none'} · Reachability: ${reachability} · States: ${countText} · Duration: ${parsed.scan_duration || 'unknown'}`;
    summary.appendChild(line);
    if (!counts.open && counts.filtered) {
      const warning = document.createElement('div'); warning.className = 'nmap-summary-warning';
      warning.textContent = 'Nmap executed successfully, but all scanned TCP ports were filtered or received no response. Verify that the target is online, the IP is current, and the VPN/network route is working.';
      summary.appendChild(warning);
    }
    summary.style.display = 'block';
  }
  document.getElementById('nmap-results-card').style.display = 'block';
  state.nmapResults = result;
  const services = ports.map(p => `${p.service} ${p.product}`);
  fetch('/api/ip/nmap/recommend', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ services }) })
    .then(r => r.json()).then(data => renderNmapRecommendations(data.scripts || [])).catch(() => {});
}

const _prevStopScanNmap = window.stopScan;
window.stopScan = function(type) {
  if (type === 'nmap') {
    if (!state.nmapJob || !state.nmapJob.id) { toast('No active Nmap scan to stop', true); return; }
    fetch(`/api/jobs/${state.nmapJob.id}/stop`, { method: 'POST' }).then(r => r.json()).then(data => {
      if (data.error) toast(data.error, true); else toast('■ Nmap scan stop requested.');
    }).catch(e => toast('Stop failed: ' + e.message, true));
    return;
  }
  _prevStopScanNmap(type);
};

document.addEventListener('DOMContentLoaded', () => {
  const nse = document.getElementById('nmap-nse-profile');
  if (nse) nse.addEventListener('change', () => {
    document.getElementById('nmap-custom-scripts-panel').style.display = nse.value === 'custom' ? 'block' : 'none';
  });
  const profile = document.getElementById('nmap-scan-profile');
  const ports = document.getElementById('nmap-ports-input');
  if (profile) profile.addEventListener('change', updateNmapPortDescription);
  if (ports) ports.addEventListener('input', updateNmapPortDescription);
  updateNmapPortDescription();
  loadNmapMetadata();
});


/* =========================================================
   Git-Dumper module (additive — wraps existing functions the
   same way this file already does for loadSubdomainResults /
   loadHistoryItem, rather than editing them in place)
   ========================================================= */

// ─── Wrap switchTab to also toggle the Git-Dumper module ──
const _origSwitchTab = switchTab;
window.switchTab = function(tab) {
  _origSwitchTab(tab);
  const mod = document.getElementById('module-gitdump');
  const tabBtn = document.getElementById('tab-gitdump');
  if (mod) mod.classList.toggle('hidden', tab !== 'gitdump');
  if (tabBtn) tabBtn.classList.toggle('active', tab === 'gitdump');
  if (tab === 'gitdump') checkGitDumperAvailability();
};

// ─── Wrap renderFindingsTable to surface .git findings ────
const _origRenderFindingsTable = renderFindingsTable;
window.renderFindingsTable = function(findings) {
  findings = Array.isArray(findings) ? findings.filter(item => typeof item === 'string') : [];
  _origRenderFindingsTable(findings);
  addGitDumperSendButtons(findings);
  collectGitDumpFindings(findings);
};

function addGitDumperSendButtons(findings) {
  const tbody = document.getElementById('findings-tbody');
  if (!tbody || !findings) return;
  const rows = tbody.querySelectorAll('tr');
  findings.forEach((url, i) => {
    if (!url.includes('/.git/HEAD')) return;
    const row = rows[i];
    if (!row) return;
    const actionTd = row.querySelector('td:last-child');
    if (!actionTd || actionTd.querySelector('.btn-gitdump-send')) return;
    const btn = document.createElement('button');
    btn.className = 'btn-icon-only btn-gitdump-send';
    btn.title = 'Send to Git-Dumper';
    btn.textContent = '⎋';
    btn.onclick = () => sendToGitDumper(url);
    actionTd.appendChild(btn);
  });
}

function collectGitDumpFindings(findings) {
  if (!findings) return;
  let added = false;
  findings.forEach(url => {
    if (url.includes('/.git/HEAD') && !state.gitdumpFindings.includes(url)) {
      state.gitdumpFindings.push(url);
      added = true;
    }
  });
  if (added) renderGitDumpFindings();
}

// ─── Wrap stopScan to add the gitdump case ─────────────────
const _origStopScan = stopScan;
window.stopScan = function(type) {
  if (type !== 'gitdump') { _origStopScan(type); return; }
  const job = state.gitdumpJob;
  if (!job || !job.id) { toast('No active dump to stop', true); return; }
  fetch(`/api/jobs/${job.id}/stop`, { method: 'POST' })
    .then(r => r.json())
    .then(data => {
      if (data.error) { toast(data.error, true); return; }
      toast('■ Dump stopped.');
    })
    .catch(e => toast('Stop failed: ' + e.message, true));
};

// ─── Send a finding from Directory Scanner into Git-Dumper ─
function sendToGitDumper(url) {
  if (!state.gitdumpFindings.includes(url)) state.gitdumpFindings.push(url);
  switchTab('gitdump');
  renderGitDumpFindings();
  selectGitDumpTarget(url);
  toast('Loaded into Git-Dumper — review and confirm to run.');
}

function addCustomGitDumpTarget() {
  const input = document.getElementById('gitdump-custom-url');
  let url = input.value.trim();
  if (!url) { toast('Enter a target URL', true); return; }
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    toast('URL must start with http:// or https://', true); return;
  }
  if (!url.endsWith('/.git/HEAD')) {
    url = url.replace(/\/$/, '') + '/.git/HEAD';
  }
  if (!state.gitdumpFindings.includes(url)) state.gitdumpFindings.push(url);
  renderGitDumpFindings();
  selectGitDumpTarget(url);
  input.value = '';
}

// ─── Render the findings list ──────────────────────────────
function renderGitDumpFindings() {
  const list = document.getElementById('gitdump-findings-list');
  const empty = document.getElementById('gitdump-no-findings');
  if (!list) return;
  list.innerHTML = '';

  if (!state.gitdumpFindings.length) {
    if (empty) empty.style.display = 'flex';
    return;
  }
  if (empty) empty.style.display = 'none';

  state.gitdumpFindings.forEach(url => {
    const selected = state.gitdumpSelected === url;
    const row = document.createElement('div');
    row.className = 'gitdump-finding-row' + (selected ? ' selected' : '');
    const urlSpan = document.createElement('span');
    urlSpan.className = 'gitdump-finding-url';
    urlSpan.textContent = url;
    const btn = document.createElement('button');
    btn.className = 'btn-secondary btn-secondary--red btn-primary--small';
    btn.textContent = selected ? '✓ Selected' : 'Select';
    btn.onclick = () => selectGitDumpTarget(url);
    row.appendChild(urlSpan);
    row.appendChild(btn);
    list.appendChild(row);
  });
}

// ─── Select a target + fetch a preview of the command ──────
function selectGitDumpTarget(url) {
  state.gitdumpSelected = url;
  document.getElementById('gitdump-target-display').textContent = url;
  document.getElementById('gitdump-confirm-card').style.display = 'block';
  const cb = document.getElementById('gitdump-authorized-checkbox');
  if (cb) cb.checked = false;
  document.getElementById('start-gitdump-btn').disabled = true;
  renderGitDumpFindings();
  previewGitDumpCommand();
}

function previewGitDumpCommand() {
  if (!state.gitdumpSelected) return;
  const label = document.getElementById('gitdump-label-input').value.trim();
  fetch('/api/gitdump/preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ git_head_url: state.gitdumpSelected, label }),
  })
    .then(r => r.json())
    .then(data => {
      if (data.error) { toast(data.error, true); return; }
      document.getElementById('gitdump-command-preview').textContent = data.command;
      document.getElementById('gitdump-path-preview').textContent = data.dump_path;
      document.getElementById('gitdump-venv-hint').textContent = data.venv_hint || '';
    })
    .catch(() => {});
}

function onGitDumpAuthChange() {
  const checked = document.getElementById('gitdump-authorized-checkbox').checked;
  document.getElementById('start-gitdump-btn').disabled = !checked || !state.gitdumpSelected;
}

// ─── Check whether the git-dumper binary is available ──────
function checkGitDumperAvailability() {
  fetch('/api/gitdump/check')
    .then(r => r.json())
    .then(data => {
      const banner = document.getElementById('gitdump-availability-banner');
      if (!banner) return;
      if (data.available) {
        banner.style.display = 'none';
      } else {
        banner.textContent = `⚠ git-dumper not found in the venv or on PATH. Install it first: source venv/bin/activate && pip install git-dumper`;
        banner.style.display = 'flex';
      }
    })
    .catch(() => {});
}

// ─── Start the dump ──────────────────────────────────────
function startGitDump() {
  if (!state.gitdumpSelected) { toast('Select a finding first', true); return; }
  const authorized = document.getElementById('gitdump-authorized-checkbox').checked;
  if (!authorized) { toast('Please confirm authorization before dumping.', true); return; }
  if (state.gitdumpJob && state.gitdumpJob.status === 'running') {
    toast('A dump is already running', true); return;
  }

  const label = document.getElementById('gitdump-label-input').value.trim();

  clearTerminal('gitdump-terminal');
  document.getElementById('gitdump-terminal-card').style.display = 'block';
  document.getElementById('gitdump-stats-row').style.display = 'grid';
  document.getElementById('gitdump-results-card').style.display = 'none';
  document.getElementById('gitdump-stat-files').textContent = '0';
  document.getElementById('gitdump-stat-elapsed').textContent = '0s';
  document.getElementById('gitdump-badge').textContent = 'RUNNING';
  document.getElementById('gitdump-badge').className = 'module-badge module-badge--running';
  document.getElementById('start-gitdump-btn').disabled = true;
  document.getElementById('stop-gitdump-btn').style.display = 'flex';

  startElapsed('gitdumpElapsedTimer', 'gitdump-stat-elapsed');
  termAppend('gitdump-terminal', `[*] Target: ${state.gitdumpSelected}`);

  fetch('/api/gitdump/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ git_head_url: state.gitdumpSelected, label, authorized: true }),
  })
    .then(r => r.json())
    .then(data => {
      if (data.error) { toast(data.error, true); resetGitDumpBtn(); return; }
      state.gitdumpJob = { id: data.job_id, label: data.label, status: 'running' };
      streamGitDumpJob(data.job_id);
      refreshHistory();
    })
    .catch(e => { toast('Failed to start dump: ' + e.message, true); resetGitDumpBtn(); });
}

function resetGitDumpBtn() {
  const cb = document.getElementById('gitdump-authorized-checkbox');
  document.getElementById('start-gitdump-btn').disabled = !(cb && cb.checked) || !state.gitdumpSelected;
  document.getElementById('stop-gitdump-btn').style.display = 'none';
  document.getElementById('gitdump-badge').textContent = 'READY';
  document.getElementById('gitdump-badge').className = 'module-badge';
  stopElapsed('gitdumpElapsedTimer');
}

// ─── SSE Stream for Git-Dumper ─────────────────────────────
function streamGitDumpJob(jobId) {
  const sse = new EventSource(`/api/jobs/${jobId}/stream`);
  let fileCount = 0;

  sse.onmessage = (e) => {
    const data = JSON.parse(e.data);

    if (data.error) { termAppend('gitdump-terminal', '[ERROR] ' + data.error); sse.close(); return; }

    if (data.line) {
      termAppend('gitdump-terminal', data.line);
      if (/^\[?Fetching /i.test(data.line) || data.line.includes('.git/objects/')) {
        fileCount++;
        document.getElementById('gitdump-stat-files').textContent = fileCount;
      }
    }

    if (data.done) {
      removeCursor('gitdump-terminal');
      sse.close();
      stopElapsed('gitdumpElapsedTimer');
      state.gitdumpJob.status = data.status;

      if (data.status === 'completed') {
        document.getElementById('gitdump-badge').textContent = 'DONE';
        document.getElementById('gitdump-badge').className = 'module-badge module-badge--done';
        loadGitDumpResults(data.result);
      } else {
        document.getElementById('gitdump-badge').textContent = data.status === 'stopped' ? 'STOPPED' : 'FAILED';
        document.getElementById('gitdump-badge').className = 'module-badge module-badge--failed';
        if (data.status !== 'stopped') toast('Dump failed. Check terminal output.', true);
      }
      document.getElementById('start-gitdump-btn').disabled = false;
      document.getElementById('stop-gitdump-btn').style.display = 'none';
      refreshHistory();
    }
  };

  sse.onerror = () => {
    termAppend('gitdump-terminal', '[ERROR] Connection to server lost.');
    sse.close();
    resetGitDumpBtn();
  };
}

function loadGitDumpResults(result) {
  if (!result) return;
  document.getElementById('gitdump-stat-files').textContent = result.file_count || 0;
  document.getElementById('gitdump-results-card').style.display = 'block';
  document.getElementById('gitdump-result-path').textContent = result.dump_path || '—';
  document.getElementById('gitdump-result-target').textContent = result.target || '—';
  document.getElementById('gitdump-result-count').textContent = result.file_count || 0;

  toast(result.file_count > 0
    ? `✓ Dump complete — ${result.file_count} files saved`
    : '⚠ Dump finished but no files retrieved');
}

function copyGitDumpPath() {
  const path = document.getElementById('gitdump-result-path').textContent;
  if (!path || path === '—') return;
  navigator.clipboard.writeText(path).then(() => toast('Path copied ✓')).catch(() => {});
}

// ─── Init: extend state + wire up the panel's inputs ───────
document.addEventListener('DOMContentLoaded', () => {
  state.gitdumpJob = null;
  state.gitdumpFindings = [];
  state.gitdumpSelected = null;
  state.gitdumpElapsedTimer = null;

  const authCb = document.getElementById('gitdump-authorized-checkbox');
  if (authCb) authCb.addEventListener('change', onGitDumpAuthChange);

  const labelInput = document.getElementById('gitdump-label-input');
  if (labelInput) labelInput.addEventListener('input', () => previewGitDumpCommand());

  const customInput = document.getElementById('gitdump-custom-url');
  if (customInput) {
    customInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') addCustomGitDumpTarget();
    });
  }

  renderGitDumpFindings();
});

// ─── Patch: history item restore for gitdump type ──────────
const _origLoadHistoryItem2 = window.loadHistoryItem;
window.loadHistoryItem = function(jobId, type) {
  const version = beginHistorySelection(type);
  if (type !== 'gitdump') return _origLoadHistoryItem2(jobId, type);
  document.getElementById('gitdump-results-card').style.display = 'none';

  toast('Loading dump results...');
  fetch(`/api/jobs/${jobId}/status`)
    .then(r => r.json())
    .then(job => {
      if (version !== historyVersion) return;
      if (job.error || job.id !== jobId || job.type !== type) throw Error();
      switchTab('gitdump');

      const result = job.result || {};
      document.getElementById('gitdump-stats-row').style.display = 'grid';
      document.getElementById('gitdump-stat-files').textContent = result.file_count || 0;
      document.getElementById('gitdump-stat-elapsed').textContent = '—';
      document.getElementById('gitdump-badge').textContent = 'DONE';
      document.getElementById('gitdump-badge').className = 'module-badge module-badge--done';
      document.getElementById('gitdump-terminal-card').style.display = 'none';
      loadGitDumpResults(result);

      document.getElementById('history-panel').classList.remove('open');
    })
    .catch(() => version === historyVersion && toast('Could not load report', true));
};

// ─── Patch: refreshHistory to label gitdump entries properly ──
window.refreshHistory = function() {
  fetch('/api/sessions')
    .then(r => r.json())
    .then(sessions => {
      const list = document.getElementById('history-list');
      if (!sessions.length) {
        list.innerHTML = '<div class="history-empty">No scans yet</div>';
        return;
      }
      list.innerHTML = '';
      sessions.forEach(s => {
        const dt = new Date(s.created_at).toLocaleString();
        const meta = s.type === 'subdomain'
          ? `Alive: ${s.result_summary?.alive_count ?? '—'}`
          : s.type === 'gitdump'
          ? `Dump: ${s.status === 'completed' ? 'done' : s.status}`
          : `Findings: ${s.result_summary?.total_findings ?? '—'}`;
        const statusColor = s.status === 'completed' ? 'var(--green)' : s.status === 'failed' ? 'var(--red)' : 'var(--cyan)';
        const canLoad    = s.status === 'completed' || (['commondir', 'hostscan'].includes(s.type) && !s.result_pending && (s.status === 'CANCELLED' || ['partial', 'stopped', 'TIMED_OUT', 'failed'].includes(s.status)));
        const canJump    = s.status === 'running';
        const isClickable = canLoad || canJump;

        const ctaText = canLoad ? 'Click to view results →'
                      : canJump ? 'Click to view live scan →'
                      : '';

        const typeLabel = s.type === 'subdomain' ? '◈ SUBDOMAIN'
                         : s.type === 'commondir' ? '◈ COMMON DIR'
                         : s.type === 'gitdump'   ? '⎋ GIT-DUMPER'
                         : '◉ DIR SCAN';

        const itemClass = 'history-item' + (isClickable ? ' history-item--clickable' : '');
        const itemEl = el('div', { className: itemClass }, [
          el('div', { className: 'history-item-top' }, [
            el('div', { className: 'history-item-type' }, [typeLabel]),
            el('div', { className: 'history-item-status', style: `color:${statusColor}` }, [s.result_pending ? 'FINALIZING' : s.status.toUpperCase()])
          ]),
          el('div', { className: 'history-item-domain' }, [s.domain]),
          el('div', { className: 'history-item-meta' }, [`${meta} · ${dt}`])
        ]);
        
        if (isClickable) {
          itemEl.appendChild(el('div', { className: 'history-item-cta' }, [ctaText]));
          itemEl.onclick = () => {
            if (canLoad) loadHistoryItem(s.id, s.type);
            else if (canJump) jumpToRunning(s.id, s.type, s.created_at);
          };
        }
        list.appendChild(itemEl);
      });
    })
    .catch(() => {});
};


/* =========================================================
   IP TARGET MODE EXTENSION
   ========================================================= */

// Extend state
state.ipJob = null;
state.ipResults = { candidates: [] };
state.ipElapsedTimer = null;

// Wrap switchTab to also handle 'ip'
const _prevSwitchTab = window.switchTab;
window.switchTab = function(tab) {
  _prevSwitchTab(tab);
  const modIp = document.getElementById('module-ip');
  const tabBtnIp = document.getElementById('tab-ip');
  if (modIp) modIp.classList.toggle('hidden', tab !== 'ip');
  if (tabBtnIp) tabBtnIp.classList.toggle('active', tab === 'ip');
};

// Wrap stopScan to handle 'ip'
const _prevStopScan = window.stopScan;
window.stopScan = function(type) {
  if (type === 'ip') {
    const job = state.ipJob;
    if (!job || !job.id) { toast('No active IP discovery to stop', true); return; }
    fetch(`/api/jobs/${job.id}/stop`, { method: 'POST' })
      .then(r => r.json())
      .then(data => {
        if (data.error) { toast(data.error, true); return; }
        toast('■ IP discovery stopped.');
        resetIpBtn();
      })
      .catch(e => toast('Stop failed: ' + e.message, true));
    return;
  }
  _prevStopScan(type);
};

function getIpTargetFullUrl() {
  const ip = (document.getElementById('ip-target-input').value || '').trim();
  const scheme = document.getElementById('ip-scheme-select').value || 'http://';
  const port = (document.getElementById('ip-port-input').value || '').trim();
  if (!ip) return null;
  return `${scheme}${ip}${port ? ':' + port : ''}`;
}

function startIpDiscovery() {
  const ip = (document.getElementById('ip-target-input').value || '').trim();
  if (!ip) {
    toast('Please enter a target IP address', true);
    return;
  }

  if (state.ipJob && state.ipJob.status === 'running') {
    toast('An IP discovery job is already running', true);
    return;
  }

  // Reset UI
  clearTerminal('ip-terminal');
  document.getElementById('ip-terminal-card').style.display = 'block';
  document.getElementById('ip-stats-row').style.display = 'grid';
  document.getElementById('ip-results-card').style.display = 'none';
  document.getElementById('ip-stat-discovered').textContent = '0';
  document.getElementById('ip-stat-resolving').textContent = '0';
  document.getElementById('ip-stat-elapsed').textContent = '0s';
  document.getElementById('ip-terminal-title').textContent = `python — ip_discovery ${ip}`;
  document.getElementById('ip-badge').textContent = 'RUNNING';
  document.getElementById('ip-badge').className = 'module-badge module-badge--running';
  document.getElementById('start-ip-btn').disabled = true;
  document.getElementById('stop-ip-btn').style.display = 'flex';

  startElapsed('ipElapsedTimer', 'ip-stat-elapsed');
  termAppend('ip-terminal', `[*] Initiating IP reconnaissance for target: ${ip}`);

  fetch('/api/ip/discover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) {
      toast(data.error, true);
      resetIpBtn();
      return;
    }
    state.ipJob = { id: data.job_id, ip: data.ip, status: 'running' };
    streamIpJob(data.job_id);
    refreshHistory();
  })
  .catch(e => {
    toast('Failed to start IP discovery: ' + e.message, true);
    resetIpBtn();
  });
}

function streamIpJob(jobId) {
  const termId = 'ip-terminal';
  const sse = new EventSource(`/api/jobs/${jobId}/stream`);

  sse.onmessage = (e) => {
    const data = JSON.parse(e.data);

    if (data.error) {
      termAppend(termId, '[ERROR] ' + data.error);
      sse.close();
      resetIpBtn();
      return;
    }

    if (data.line) {
      termAppend(termId, data.line);
    }

    if (data.done) {
      removeCursor(termId);
      sse.close();
      stopElapsed('ipElapsedTimer');
      if (state.ipJob) state.ipJob.status = data.status;

      if (data.status === 'completed') {
        document.getElementById('ip-badge').textContent = 'DONE';
        document.getElementById('ip-badge').className = 'module-badge module-badge--done';
        loadIpDiscoveryResults(data.result);
      } else {
        document.getElementById('ip-badge').textContent = data.status === 'stopped' ? 'STOPPED' : 'FAILED';
        document.getElementById('ip-badge').className = 'module-badge module-badge--failed';
        if (data.status !== 'stopped') toast('IP discovery failed. Check terminal output.', true);
      }
      document.getElementById('start-ip-btn').disabled = false;
      document.getElementById('stop-ip-btn').style.display = 'none';
      refreshHistory();
    }
  };

  sse.onerror = () => {
    termAppend(termId, '[ERROR] Connection to server lost.');
    sse.close();
    resetIpBtn();
  };
}

function resetIpBtn() {
  document.getElementById('start-ip-btn').disabled = false;
  document.getElementById('stop-ip-btn').style.display = 'none';
  document.getElementById('ip-badge').textContent = 'READY';
  document.getElementById('ip-badge').className = 'module-badge';
  stopElapsed('ipElapsedTimer');
}

function loadIpDiscoveryResults(result) {
  if (!result || !result.candidates) return;
  state.ipResults = { candidates: result.candidates, ip: result.ip };

  const resolvingCount = result.candidates.filter(c => c.resolves_to_target).length;
  document.getElementById('ip-stat-discovered').textContent = result.candidates.length;
  document.getElementById('ip-stat-resolving').textContent = resolvingCount;

  renderIpCandidates(result.candidates);
  document.getElementById('ip-results-card').style.display = 'block';

  if (result.candidates.length > 0) {
    toast(`✓ Discovered ${result.candidates.length} candidate hostname(s)! Review candidates below.`);
  } else {
    toast('Reconnaissance complete. No hostnames discovered from PTR or TLS cert.');
  }
}

function renderIpCandidates(candidates) {
  const tbody = document.getElementById('ip-results-tbody');
  if (!tbody) return;
  tbody.innerHTML = '';

  if (!candidates || candidates.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-dim);padding:1.5rem;font-family:var(--mono);font-size:0.78rem;">No hostnames discovered. You can still scan the IP directly using the buttons above.</td></tr>`;
    return;
  }

  candidates.forEach((cand, idx) => {
    const tr = document.createElement('tr');

    const tdNum = document.createElement('td');
    tdNum.className = 'num';
    tdNum.textContent = idx + 1;

    const tdHost = document.createElement('td');
    tdHost.className = 'host';
    const code = document.createElement('code');
    code.style.color = 'var(--text-primary)';
    code.textContent = cand.hostname;
    tdHost.appendChild(code);

    const tdSources = document.createElement('td');
    cand.sources.forEach(src => {
      const sp = document.createElement('span');
      sp.className = 'chip';
      sp.style.marginRight = '0.3rem';
      sp.style.padding = '0.15rem 0.5rem';
      sp.style.fontSize = '0.72rem';
      sp.textContent = src === 'reverse_dns' ? 'PTR' : 'TLS SAN';
      tdSources.appendChild(sp);
    });

    const tdStatus = document.createElement('td');
    if (cand.resolves_to_target) {
      tdStatus.innerHTML = `<span style="color:var(--green);font-size:0.8rem;font-weight:500;">✓ Resolves to target IP</span>`;
    } else {
      const ips = (cand.resolved_ips && cand.resolved_ips.length) ? ` (${cand.resolved_ips.join(', ')})` : ' (no DNS)';
      tdStatus.innerHTML = `<span style="color:var(--orange);font-size:0.8rem;font-weight:500;">⚠ Unverified Candidate${ips}</span>`;
    }

    const tdAction = document.createElement('td');
    tdAction.style.cssText = 'display:flex;gap:0.4rem;flex-wrap:wrap;align-items:center;';

    const btn = document.createElement('button');
    btn.className = 'btn-secondary btn-secondary--small';
    btn.textContent = 'Run Subdomain Scan →';
    btn.title = 'Pre-fills domain in Subdomain Finder (requires manual start)';
    btn.onclick = () => prefillDomainScan(cand.hostname);
    tdAction.appendChild(btn);

    const btnDir = document.createElement('button');
    btnDir.className = 'btn-primary btn-primary--small';
    btnDir.style.cssText = 'background:linear-gradient(135deg,#00d4ff,#0090b3);box-shadow:0 2px 8px rgba(0,212,255,0.2);font-size:0.72rem;padding:0.3rem 0.7rem;';
    btnDir.textContent = '📂 Run Directory Scan';
    btnDir.title = 'Run hostname-aware directory scan (connects to IP, uses hostname for Host/SNI)';
    btnDir.onclick = () => openHostscanConfig(cand, state.ipResults.ip || '');
    tdAction.appendChild(btnDir);

    tr.appendChild(tdNum);
    tr.appendChild(tdHost);
    tr.appendChild(tdSources);
    tr.appendChild(tdStatus);
    tr.appendChild(tdAction);
    tbody.appendChild(tr);
  });
}

function prefillDomainScan(hostname) {
  const domInput = document.getElementById('domain-input');
  if (domInput) domInput.value = hostname;
  switchTab('subdomain');
  toast(`Candidate "${hostname}" loaded into Subdomain Finder. Click Start Scan to begin.`);
}

function scanIpSensitiveFiles() {
  const targetUrl = getIpTargetFullUrl();
  if (!targetUrl) {
    toast('Please enter a target IP address first', true);
    return;
  }
  const ip = (document.getElementById('ip-target-input').value || '').trim();

  // Switch to directory scanner tab
  switchTab('dirscan');
  switchDirSubTab('sensitive');

  // Trigger directly via /api/scan/directories with target_url
  clearTerminal('dir-terminal');
  document.getElementById('dir-terminal-card').style.display = 'block';
  document.getElementById('dir-stats-row').style.display = 'grid';
  document.getElementById('dir-results-card').style.display = 'none';
  document.getElementById('dir-stat-scanned').textContent = '0';
  document.getElementById('dir-stat-found').textContent = '0';
  document.getElementById('dir-stat-elapsed').textContent = '0s';
  document.getElementById('dir-terminal-title').textContent = `python — dir_search_async.py ${targetUrl}`;
  document.getElementById('dir-badge').textContent = 'RUNNING';
  document.getElementById('dir-badge').className = 'module-badge module-badge--running module-badge--orange';
  document.getElementById('start-dir-btn').disabled = true;
  document.getElementById('stop-dir-btn').style.display = 'flex';

  startElapsed('dirElapsedTimer', 'dir-stat-elapsed');
  termAppend('dir-terminal', `[*] Starting Sensitive File Scan on direct IP target: ${targetUrl}`);

  fetch('/api/scan/directories', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target_url: targetUrl, domain: ip }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) { toast(data.error, true); resetDirBtn(); return; }
    state.dirJob = { id: data.job_id, domain: ip, status: 'running' };
    streamJob(data.job_id, 'dirscan');
    refreshHistory();
  })
  .catch(e => { toast('Failed to start scan: ' + e.message, true); resetDirBtn(); });
}

function scanIpCommonDirs() {
  const targetUrl = getIpTargetFullUrl();
  if (!targetUrl) {
    toast('Please enter a target IP address first', true);
    return;
  }
  const ip = (document.getElementById('ip-target-input').value || '').trim();

  // Switch to directory scanner common tab
  switchTab('dirscan');
  switchDirSubTab('common');
  selectCommonSource('custom');

  // Set the inputs on the common tab
  const commonUrlInput = document.getElementById('common-target-url');
  if (commonUrlInput) commonUrlInput.value = targetUrl;
  const commonLabelInput = document.getElementById('common-domain-label');
  if (commonLabelInput) commonLabelInput.value = ip;

  toast(`Loaded ${targetUrl} into Common Directory Scanner. Click Start to run or review options.`);
}

function downloadIpCandidates() {
  if (!state.ipResults || !state.ipResults.candidates || !state.ipResults.candidates.length) {
    toast('No candidates to export', true);
    return;
  }
  const jsonStr = JSON.stringify(state.ipResults, null, 2);
  const blob = new Blob([jsonStr], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `ip_recon_${state.ipResults.ip || 'candidates'}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}


/* =========================================================
   HOSTNAME-AWARE DIRECTORY SCANNING (Additive Extension)
   ========================================================= */

// ─── State for hostscan ───────────────────────────────────
state.hostscanJob = null;
state.hostscanPending = null;  // { cand, ip } waiting for confirm
state.hostscanProto = 'https';

// ─── Open config modal ───────────────────────────────────
function openHostscanConfig(cand, ip) {
  state.hostscanPending = { cand, ip };
  state.hostscanProto = 'https';

  // Set defaults from candidate
  const defaultPort = 443;
  document.getElementById('hs-port-input').value = defaultPort;

  // Highlight selected protocol
  document.getElementById('hs-proto-https').style.opacity = '1';
  document.getElementById('hs-proto-http').style.opacity = '0.4';

  // Summary
  const verifiedLabel = cand.resolves_to_target
    ? '<span style="color:var(--green)">✓ Verified</span>'
    : '<span style="color:var(--orange)">⚠ Unverified</span>';
  const sourceLabel = (cand.sources || []).map(s =>
    s === 'reverse_dns' ? 'PTR' : s.replace('tls_cert_', 'TLS ').toUpperCase()
  ).join(', ');

  document.getElementById('hostscan-config-summary').innerHTML =
    `<div>Hostname&nbsp;&nbsp;&nbsp;: <b>${cand.hostname}</b></div>` +
    `<div>Target IP&nbsp;&nbsp;: <b>${ip}</b></div>` +
    `<div>Source&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;: <b>${sourceLabel}</b></div>` +
    `<div>DNS Status : ${verifiedLabel}</div>`;

  const modal = document.getElementById('hostscan-config-modal');
  modal.style.display = 'flex';
}

function closeHostscanConfigModal() {
  document.getElementById('hostscan-config-modal').style.display = 'none';
  state.hostscanPending = null;
}

function selectHostscanProto(proto) {
  state.hostscanProto = proto;
  document.getElementById('hs-proto-https').style.opacity = proto === 'https' ? '1' : '0.4';
  document.getElementById('hs-proto-http').style.opacity  = proto === 'http'  ? '1' : '0.4';
  const portEl = document.getElementById('hs-port-input');
  if (!portEl.value || portEl.value === '443' || portEl.value === '80') {
    portEl.value = proto === 'https' ? '443' : '80';
  }
}

// ─── Launch hostscan (from config modal) ─────────────────
function launchHostscan() {
  if (!state.hostscanPending) { toast('No candidate selected', true); return; }
  const { cand, ip } = state.hostscanPending;
  const port = parseInt(document.getElementById('hs-port-input').value, 10);
  if (!port || port < 1 || port > 65535) {
    toast('Invalid port number', true); return;
  }

  closeHostscanConfigModal();

  // If unverified, show confirmation modal first
  if (!cand.resolves_to_target) {
    _showUnverifiedModal(cand, ip, port, state.hostscanProto);
  } else {
    _startHostscanJob(ip, cand.hostname, state.hostscanProto, port, false, cand);
  }
}

// ─── Unverified confirmation modal ───────────────────────
function _showUnverifiedModal(cand, ip, port, proto) {
  state.hostscanPending = { cand, ip, port, proto };

  const sourceLabel = (cand.sources || []).map(s =>
    s === 'reverse_dns' ? 'PTR' : s.replace('tls_cert_', 'TLS ').toUpperCase()
  ).join(', ');
  const resolvedIps = cand.resolved_ips && cand.resolved_ips.length
    ? cand.resolved_ips.join(', ')
    : 'Not resolved';

  document.getElementById('hostscan-modal-body').innerHTML =
    `<div style="margin-bottom:0.8rem;"><b>Hostname:</b> ${cand.hostname}</div>` +
    `<div><b>Target IP:</b> ${ip}</div>` +
    `<div><b>Source:</b> ${sourceLabel}</div>` +
    `<div><b>Forward DNS:</b> <span style="color:var(--orange)">${resolvedIps}</span></div>` +
    `<div><b>Protocol:</b> ${proto}   <b>Port:</b> ${port}</div>`;

  const modal = document.getElementById('hostscan-modal');
  modal.style.display = 'flex';
}

function closeHostscanModal() {
  document.getElementById('hostscan-modal').style.display = 'none';
  state.hostscanPending = null;
}

function confirmUnverifiedHostscan() {
  if (!state.hostscanPending) return;
  const { cand, ip, port, proto } = state.hostscanPending;
  closeHostscanModal();
  _startHostscanJob(ip, cand.hostname, proto, port, true, cand);
}

// ─── Start Hostscan & Transfer Ownership to Directory Scanner ─
function _startHostscanJob(ip, hostname, protocol, port, acceptUnverified, candMeta) {
  if ((state.hostscanJob && state.hostscanJob.status === 'running') ||
      (state.commonJob && state.commonJob.status === 'running')) {
    toast('A directory scan is already running.', true);
    return;
  }

  const defaultPort = (protocol === 'https' ? 443 : 80);
  const targetUrl = (port === defaultPort)
    ? `${protocol}://${hostname}`
    : `${protocol}://${hostname}:${port}`;

  // 1. Navigate to Directory Scanner module
  switchTab('dirscan');
  switchDirSubTab('common');
  selectCommonSource('custom');

  // 2. Populate inputs with hostname-based target
  const urlInput = document.getElementById('common-target-url');
  if (urlInput) urlInput.value = targetUrl;
  const labelInput = document.getElementById('common-domain-label');
  if (labelInput) labelInput.value = hostname;

  // 3. Render Target Information Banner
  const banner = document.getElementById('hostscan-target-banner');
  const details = document.getElementById('hostscan-banner-details');
  if (banner && details) {
    const srcList = candMeta && candMeta.sources ? candMeta.sources.join(', ') : 'TLS SAN';
    const isVer = candMeta && candMeta.resolves_to_target;
    const verText = isVer ? '<span style="color:var(--green)">Verified</span>' : '<span style="color:var(--orange)">Unverified (Operator Accepted)</span>';

    details.innerHTML =
      `<div><b>Hostname:</b> ${hostname}</div>` +
      `<div><b>Pinned Target IP:</b> ${ip}</div>` +
      `<div><b>Protocol:</b> ${protocol.toUpperCase()}</div>` +
      `<div><b>Port:</b> ${port}</div>` +
      `<div><b>Scan Type:</b> Hostname-Aware Directory Enumeration</div>` +
      `<div><b>Discovery Source:</b> ${srcList}</div>` +
      `<div><b>Verification:</b> ${verText}</div>`;
    banner.style.display = 'block';
  }

  // 4. Reset Directory Scanner Terminal & Stats
  clearTerminal('common-terminal');
  document.getElementById('common-terminal-card').style.display = 'block';
  document.getElementById('common-stats-row').style.display = 'grid';
  document.getElementById('common-results-card').style.display = 'none';
  historyVersion++;
  SavedResults.selection = null;
  state.reportJob = null;
  state.commonResults = { findings: [], _outputFile: null };
  const hostscanStatus = document.getElementById('common-results-status');
  if (hostscanStatus) hostscanStatus.textContent = '';
  document.getElementById('common-stat-scanned').textContent = '0';
  document.getElementById('common-stat-found').textContent = '0';
  document.getElementById('common-stat-elapsed').textContent = '0s';
  document.getElementById('common-terminal-title').textContent =
    `ffuf — hostscan ${targetUrl}/FUZZ (pinned to ${ip}:${port})`;
  document.getElementById('dir-badge').textContent = 'RUNNING';
  document.getElementById('dir-badge').className = 'module-badge module-badge--running module-badge--orange';
  document.getElementById('start-common-btn').disabled = true;
  document.getElementById('stop-common-btn').style.display = 'flex';

  startElapsed('commonElapsedTimer', 'common-stat-elapsed');
  termAppend('common-terminal', `[*] Hostname-Aware Directory Scan starting`);
  termAppend('common-terminal', `[*] Target IP   : ${ip}`);
  termAppend('common-terminal', `[*] Hostname    : ${hostname}`);
  termAppend('common-terminal', `[*] URL Pattern : ${targetUrl}/FUZZ`);
  termAppend('common-terminal', `[*] IP Pinning  : Connecting directly to ${ip}:${port}`);

  // 5. Fire single API call to create and start the hostscan job
  fetch('/api/ip/hostscan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip, hostname, protocol, port, accept_unverified: acceptUnverified }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error === 'unverified_candidate') {
      toast('Backend requires explicit acceptance for unverified candidate.', true);
      resetCommonBtn();
      return;
    }
    if (data.error) {
      toast(data.error, true);
      resetCommonBtn();
      return;
    }
    // Register job under hostscanJob and commonJob so Directory Scanner owns it
    state.hostscanJob = { id: data.job_id, hostname, ip, status: 'running' };
    state.commonJob = { id: data.job_id, domain: hostname, status: 'running' };

    // Stream directly into common-terminal
    streamCommonJob(data.job_id);
    refreshHistory();
  })
  .catch(e => {
    toast('Failed to start scan: ' + e.message, true);
    resetCommonBtn();
  });
}

// ─── Wrap stopScan to handle hostscan jobs ────────────────
const _prevStopScanHs = window.stopScan;
window.stopScan = function(type) {
  if (type === 'commondir' && state.hostscanJob && state.hostscanJob.status === 'running') {
    const job = state.hostscanJob;
    fetch(`/api/jobs/${job.id}/stop`, { method: 'POST' })
      .then(r => r.json())
      .then(data => {
        if (data.error) { toast(data.error, true); return; }
        toast('Stop requested. Waiting for final results.');
      })
      .catch(e => toast('Stop failed: ' + e.message, true));
    return;
  }
  _prevStopScanHs(type);
};

// ─── Wrap refreshHistory to label hostscan entries ───────
let historyRequest = 0;
window.refreshHistory = function() {
  const version = ++historyRequest;
  fetch('/api/sessions')
    .then(r => r.json())
    .then(sessions => {
      if (version !== historyRequest) return;
      const list = document.getElementById('history-list');
      if (!sessions.length) {
        list.innerHTML = '<div class="history-empty">No scans yet</div>';
        return;
      }
      list.innerHTML = '';
      sessions.forEach(s => {
        const dt = new Date(s.created_at).toLocaleString();
        const meta = s.type === 'subdomain'
          ? `Alive: ${s.result_summary?.alive_count ?? '—'}`
          : s.type === 'gitdump'
          ? `Dump: ${s.status === 'completed' ? 'done' : s.status}`
          : s.type === 'hostscan'
          ? `Paths: ${s.result_summary?.total_findings ?? '—'}`
          : `Findings: ${s.result_summary?.total_findings ?? '—'}`;
        const statusColor = s.status === 'completed' ? 'var(--green)' : s.status === 'failed' ? 'var(--red)' : 'var(--cyan)';
        const canLoad    = s.status === 'completed' || (['commondir', 'hostscan'].includes(s.type) && !s.result_pending && (s.status === 'CANCELLED' || ['partial', 'stopped', 'TIMED_OUT', 'failed'].includes(s.status)));
        const canJump    = s.status === 'running';
        const isClickable = canLoad || canJump;

        const ctaText = canLoad ? 'Click to view results →'
                      : canJump ? 'Click to view live scan →'
                      : '';

        const typeLabel = s.type === 'subdomain' ? '◈ SUBDOMAIN'
                         : s.type === 'commondir' ? '◈ COMMON DIR'
                         : s.type === 'gitdump'   ? '⎋ GIT-DUMPER'
                         : s.type === 'hostscan'  ? '📂 HOST SCAN'
                         : s.type === 'ip_discovery' ? '🌐 IP RECON'
                         : '◉ DIR SCAN';

        const itemClass = 'history-item' + (isClickable ? ' history-item--clickable' : '');
        const itemEl = el('div', { className: itemClass }, [
          el('div', { className: 'history-item-top' }, [
            el('div', { className: 'history-item-type' }, [typeLabel]),
            el('div', { className: 'history-item-status', style: `color:${statusColor}` }, [s.result_pending ? 'FINALIZING' : s.status.toUpperCase()])
          ]),
          el('div', { className: 'history-item-domain' }, [s.domain]),
          el('div', { className: 'history-item-meta' }, [`${meta} · ${dt}`])
        ]);

        if (isClickable) {
          itemEl.appendChild(el('div', { className: 'history-item-cta' }, [ctaText]));
          itemEl.tabIndex = 0;
          itemEl.setAttribute('role', 'button');
          itemEl.onkeydown = e => {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); itemEl.click(); }
          };
          itemEl.onclick = () => {
            if (canLoad) loadHistoryItem(s.id, s.type);
            else if (canJump) jumpToRunning(s.id, s.type, s.created_at);
          };
        }
        list.appendChild(itemEl);
      });
    })
    .catch(() => {});
};

// ─── Init ─────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  state.hostscanJob = null;
  state.hostscanPending = null;
  state.hostscanProto = 'https';

  // Close modals on background click
  const hsModal = document.getElementById('hostscan-modal');
  const hsCfgModal = document.getElementById('hostscan-config-modal');
  if (hsModal) hsModal.addEventListener('click', e => { if (e.target === hsModal) closeHostscanModal(); });
  if (hsCfgModal) hsCfgModal.addEventListener('click', e => { if (e.target === hsCfgModal) closeHostscanConfigModal(); });

  // Port input: update default when protocol buttons change
  const portEl = document.getElementById('hs-port-input');
  if (portEl) {
    portEl.addEventListener('keydown', e => { if (e.key === 'Enter') launchHostscan(); });
  }
});
