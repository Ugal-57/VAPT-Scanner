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
  root.append(el('h2', 'Asset overview'), bar, body);

  async function api(path) {
    const res = await fetch('/api/assets' + path, { headers: { Authorization: 'Bearer ' + sessionStorage.getItem('vapt_api_token') } });
    if (!res.ok) throw Error(res.status);
    return res.json();
  }
  async function loadAssets() {
    try {
      const assets = await api(''), current = select.value;
      select.replaceChildren(...assets.map(a => new Option(a, a)));
      if (assets.includes(current)) select.value = current;
      if (!assets.length) { data = null; body.replaceChildren(el('p', 'No finished scans stored yet.')); return; }
      await load();
    } catch { data = null; body.replaceChildren(el('p', 'Could not load results. Check your API token and refresh.')); }
  }
  async function load() {
    const wanted = select.value, next = await api('/' + encodeURIComponent(wanted) + '/summary');
    if (wanted !== select.value) return;
    data = next; section = level = ''; page = 0; render();
  }
  const matches = () => data.rows.filter(r => (!section || r.section === section) && (!level || r.level === level)
    && Object.values(r).join(' ').toLowerCase().includes(search.value.trim().toLowerCase()));

  function chart(title, name) {
    const counts = {};
    data.rows.filter(r => r.section === name && r.level).forEach(r => counts[r.level] = (counts[r.level] || 0) + 1);
    const box = el('div', undefined, 'av-chart'), max = Math.max(1, ...Object.values(counts));
    box.append(el('h3', title));
    if (!Object.keys(counts).length) box.append(el('p', 'No data'));
    Object.entries(counts).forEach(([key, n]) => {
      const row = button('', () => { section = name; level = key; page = 0; render(); });
      const fill = el('i'); fill.style.width = (n / max * 100) + '%';
      const track = el('span'); track.append(fill);
      row.append(el('span', key), track, el('b', n));
      box.append(row);
    });
    return box;
  }
  function render() {
    const cards = el('div', undefined, 'av-cards');
    Object.entries(SECTIONS).forEach(([name, types]) => {
      const scans = data.scans.filter(s => types.includes(s.type));
      const count = data.rows.filter(r => r.section === name).length;
      const value = count || (!scans.length ? 'Not scanned' : scans.some(s => s.available) ? 0 : 'Unavailable');
      const card = button('', () => { section = section === name ? '' : name; level = ''; page = 0; render(); });
      card.className = section === name ? 'active' : '';
      card.append(el('span', name), el('strong', value));
      cards.append(card);
    });
    const charts = el('div', undefined, 'av-charts');
    charts.append(chart('Finding severity', 'Findings'), chart('Path HTTP status', 'Paths'), chart('Port state', 'Ports'));
    const rows = matches(), pages = Math.max(1, Math.ceil(rows.length / 25));
    page = Math.min(page, pages - 1);
    const table = el('table'), head = table.insertRow();
    ['Section', 'Host', 'Item', 'Detail', 'Level'].forEach(h => head.append(el('th', h)));
    rows.slice(page * 25, page * 25 + 25).forEach(r => {
      const tr = table.insertRow();
      [r.section, r.host, r.item, r.detail, r.level].forEach(v => tr.insertCell().textContent = v);
    });
    const wrap = el('div', undefined, 'av-table'); wrap.append(table);
    const nav = el('div', undefined, 'av-bar');
    nav.append(button('Previous', () => { page = Math.max(0, page - 1); render(); }),
      el('span', `${rows.length} rows · page ${page + 1} of ${pages}`), button('Next', () => { page++; render(); }));
    const timeline = el('ul');
    data.scans.forEach(s => timeline.append(el('li', `${(s.finished_at || 'unknown time').slice(0, 19)} · ${s.type} · ${s.asset} · ${s.status}`)));
    body.replaceChildren(cards, charts, wrap, nav, el('h3', 'Scan timeline'), timeline);
  }
  function save(format) {
    if (!data) return;
    const keys = ['section', 'host', 'item', 'detail', 'level'], rows = matches();
    const cell = v => '"' + (/^\s*[=+\-@]/.test(v) ? "'" : '') + String(v).replaceAll('"', '""') + '"';
    const text = format === 'json' ? JSON.stringify(rows, null, 2)
      : [keys.join(','), ...rows.map(r => keys.map(k => cell(r[k])).join(','))].join('\r\n');
    const a = el('a'); a.href = URL.createObjectURL(new Blob([text]));
    a.download = 'asset-results.' + format; a.click(); URL.revokeObjectURL(a.href);
  }
  select.onchange = () => load().catch(loadAssets);
  search.oninput = () => { if (data) { page = 0; render(); search.focus(); } };
  new MutationObserver(() => {
    const hidden = history.classList.contains('hidden');
    if (root.classList.contains('hidden') && !hidden) loadAssets();
    root.classList.toggle('hidden', hidden);
  }).observe(history, { attributes: true, attributeFilter: ['class'] });
})();
