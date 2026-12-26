(() => {
  const history = document.querySelector('#module-history');
  const root = document.createElement('section');
  root.className = 'module asset-view hidden';
  history.before(root);

  const el = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  const SECTIONS = { 'Subdomains': ['subdomain', 'ip_discovery'], 'Alive hosts': ['subdomain'], 'Ports': ['nmap'],
    'Paths': ['dirscan', 'commondir', 'hostscan'], 'Findings': ['nuclei'], 'Git exposure': ['gitdump'] };
  let data = null, section = '', level = '', page = 0;

  const select = el('select'), search = el('input'), body = el('div');
  search.placeholder = 'Search this asset…';
  const bar = el('div', undefined, 'av-bar');
  const button = (label, fn) => { const b = el('button', label); b.type = 'button'; b.onclick = fn; return b; };
  bar.append(select, search, button('Refresh', loadAssets), button('JSON', () => save('json')), button('CSV', () => save('csv')));
  root.append(el('small', 'REPORTING WORKSPACE', 'av-eyebrow'), el('h2', 'Asset overview'), bar, body);

  async function api(path) {
    const res = await fetch('/api/assets' + path, { headers: { Authorization: 'Bearer ' + sessionStorage.getItem('vapt_api_token') } });
    if (!res.ok) throw Error(res.status);
    return res.json();
  }
  let requestId = 0;
  async function loadAssets(refresh = true) {
    const id = ++requestId;
    data = null;
    body.replaceChildren(el('p', 'Loading stored results…'));
    try {
      if (refresh === false) { await load(id); return; }
      const assets = await api(''), current = select.value;
      if (id !== requestId) return;
      select.replaceChildren(...assets.map(a => new Option(a, a)));
      if (assets.includes(current)) select.value = current;
      if (!assets.length) { data = null; body.replaceChildren(el('p', 'No finished scans stored yet.')); return; }
      await load(id);
    } catch { if (id !== requestId) return; data = null; body.replaceChildren(el('p', 'Could not load results. Check your API token and refresh.')); }
  }
  async function load(id) {
    const wanted = select.value, next = await api('/' + encodeURIComponent(wanted) + '/summary');
    if (id !== requestId || wanted !== select.value) return;
    data = next; section = level = ''; page = 0; render();
  }
  const matches = () => data.rows.filter(r => (!section || r.section === section) && (!level || r.level === level)
    && Object.values(r).join(' ').toLowerCase().includes(search.value.trim().toLowerCase()));

  const svg = (tag, attrs) => {
    const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, v));
    return n;
  };
  const tally = (rows, key) => rows.reduce((m, r) => m.set(r[key], (m.get(r[key]) || 0) + 1), new Map());
  const pick = (name, lvl) => { section = name; level = lvl; page = 0; render(); };
  const panel = (title, cls) => { const n = el('div', undefined, 'av-panel ' + (cls || '')); n.append(el('h3', title)); return n; };

  function line(values, width, height) {
    const box = svg('svg', { viewBox: `0 0 ${width} ${height}`, class: 'av-line' });
    const max = Math.max(1, ...values), step = (width - 8) / Math.max(1, values.length - 1);
    const points = values.map((v, i) => [4 + i * step, height - 4 - v / max * (height - 8)]);
    box.append(svg('polyline', { points: points.join(' ') }));
    points.forEach(([x, y]) => box.append(svg('circle', { cx: x, cy: y, r: 3 })));
    return box;
  }
  function trend() {
    const box = panel('Results per scan'), scans = [...data.scans].reverse().slice(-20);
    box.append(line(scans.map(s => s.results), 420, 180),
      el('small', `Last ${scans.length} scans, oldest to newest · peak ${Math.max(0, ...scans.map(s => s.results))}`));
    return box;
  }
  function donut() {
    const box = panel('Severity distribution'), counts = tally(data.rows.filter(r => r.section === 'Findings'), 'level');
    const total = [...counts.values()].reduce((a, b) => a + b, 0);
    if (!total) { box.append(el('p', 'No findings stored')); return box; }
    const ring = svg('svg', { viewBox: '0 0 42 42', class: 'av-donut' }), legend = el('div', undefined, 'av-legend');
    let start = 25;
    ['critical', 'high', 'medium', 'low', 'info', 'unknown'].filter(k => counts.has(k)).forEach(k => {
      const share = counts.get(k) / total * 100;
      ring.append(svg('circle', { cx: 21, cy: 21, r: 15.9155, class: 'sev-' + k, 'stroke-dasharray': `${share} ${100 - share}`, 'stroke-dashoffset': start }));
      start -= share;
      const item = button(`${k}: ${counts.get(k)}`, () => pick('Findings', k));
      item.className = 'sev-' + k;
      legend.append(item);
    });
    const label = svg('text', { x: 21, y: 23, 'text-anchor': 'middle' });
    label.textContent = total;
    ring.append(label);
    const wrap = el('div', undefined, 'av-split'); wrap.append(ring, legend); box.append(wrap);
    return box;
  }
  function bars(title, rows, key) {
    const box = panel(title), counts = tally(rows.filter(r => r[key]), key), max = Math.max(1, ...counts.values());
    if (!counts.size) box.append(el('p', 'No data'));
    counts.forEach((n, name) => {
      const row = button('', () => key === 'section' ? pick(name, '') : pick(rows[0].section, name));
      const fill = el('i'); fill.style.width = (n / max * 100) + '%';
      const track = el('span'); track.append(fill);
      row.className = 'av-row';
      row.append(el('span', name), el('b', n), track);
      box.append(row);
    });
    return box;
  }
  function grid(headers, lines) {
    const wrap = el('div', undefined, 'av-table'), table = el('table'), head = table.insertRow();
    headers.forEach(h => head.append(el('th', h)));
    lines.forEach(values => { const tr = table.insertRow(); values.forEach(v => tr.insertCell().textContent = v); });
    wrap.append(table);
    return wrap;
  }
  function render() {
    const cards = el('div', undefined, 'av-cards');
    Object.entries(SECTIONS).forEach(([name, types]) => {
      const scans = data.scans.filter(s => types.includes(s.type));
      const count = data.rows.filter(r => r.section === name).length;
      const value = count || (!scans.length ? 'Not scanned' : scans.some(s => s.available) ? 0 : 'Unavailable');
      const card = button('', () => pick(section === name ? '' : name, ''));
      card.className = section === name ? 'active' : '';
      card.append(el('span', name), el('strong', value));
      if (scans.length > 1) card.append(line([...scans].reverse().map(s => s.results), 120, 32));
      cards.append(card);
    });
    const charts = el('div', undefined, 'av-charts');
    charts.append(trend(), donut(), bars('Results by category', data.rows, 'section'));
    const more = el('div', undefined, 'av-charts');
    more.append(bars('Path HTTP status', data.rows.filter(r => r.section === 'Paths'), 'level'),
      bars('Port state', data.rows.filter(r => r.section === 'Ports'), 'level'));
    const rows = matches(), pages = Math.max(1, Math.ceil(rows.length / 25));
    page = Math.min(page, pages - 1);
    const results = panel(section ? `${section}${level ? ' · ' + level : ''}` : 'All results', 'av-wide');
    const nav = el('div', undefined, 'av-bar');
    nav.append(button('Previous', () => { page = Math.max(0, page - 1); render(); }),
      el('span', `${rows.length} rows · page ${page + 1} of ${pages}`), button('Next', () => { page++; render(); }),
      button('Clear filter', () => pick('', '')));
    results.append(grid(['Section', 'Host', 'Item', 'Detail', 'Level'],
      rows.slice(page * 25, page * 25 + 25).map(r => [r.section, r.host, r.item, r.detail, r.level])), nav);
    const history = panel(`Scans (${data.scans.length})`, 'av-wide');
    history.append(grid(['Scan', 'Date', 'Host', 'Results', 'Status'],
      data.scans.map(s => [s.type, (s.finished_at || 'unknown').slice(0, 19).replace('T', ' '), s.asset, s.available ? s.results : 'Unavailable', s.status])));
    body.replaceChildren(cards, charts, more, results, history);
  }
  function save(format) {
    if (!data) return;
    const keys = ['section', 'host', 'item', 'detail', 'level'];
    const rows = matches().map(row => Object.fromEntries(keys.map(k =>
      [k, SavedResults.cleanExportField(row[k], k)])));
    const cell = v => '"' + (/^\s*[=+\-@]/.test(v) ? "'" : '') + String(v).replaceAll('"', '""') + '"';
    const text = format === 'json' ? JSON.stringify(rows, null, 2)
      : [keys.join(','), ...rows.map(r => keys.map(k => cell(r[k])).join(','))].join('\r\n');
    const a = el('a'); a.href = URL.createObjectURL(new Blob([text], { type: format === 'json' ? 'application/json' : 'text/csv;charset=utf-8' }));
    a.download = 'asset-results.' + format; a.click(); URL.revokeObjectURL(a.href);
  }
  select.onchange = () => loadAssets(false);
  search.oninput = () => { if (data) { page = 0; render(); search.focus(); } };
  new MutationObserver(() => {
    const hidden = history.classList.contains('hidden');
    if (hidden) requestId++;
    if (root.classList.contains('hidden') && !hidden) loadAssets();
    root.classList.toggle('hidden', hidden);
  }).observe(history, { attributes: true, attributeFilter: ['class'] });
})();
