// The common and hostname-aware panels share one report selection.
const SavedResults = {
  terminal: ['completed','partial','stopped','CANCELLED','TIMED_OUT','failed'],
  async select(id, type, request, show) {
    const selection = this.selection = {};
    show('Loading report…');
    try {
      if (typeof id !== 'string' || !/^[a-zA-Z0-9_-]{1,80}$/.test(id)) throw Error();
      const response = await request('/api/jobs/' + encodeURIComponent(id) + '/status');
      const job = await response.json();
      if (selection !== this.selection) return;
      if (!response.ok || job.id !== id || job.type !== type) throw Error();
      if (job.result_pending || !this.terminal.includes(job.status)) {
        show('Results pending. Reopen from history after finalization.');
        return;
      }
      show('', job);
    } catch {
      if (selection === this.selection) show('Report unavailable. Retry from history.');
    }
  },
  link(value) {
    if (typeof value !== 'string' || !/^https?:\/\/[^/?#\\]/i.test(value) || /[\s\\<>"\x00-\x1f]/.test(value)) return false;
    if (/%(?![0-9a-f]{2})/i.test(value)) return false;
    try {
      const url = new URL(value);
      return !!url.hostname && !url.username && !url.password;
    } catch { return false; }
  },
  byteFormat: new Intl.NumberFormat("en-US"),
  size(bytes) {
    return bytes === null ? "—" : this.byteFormat.format(bytes) + " B";
  },
  order(rows, key, direction) {
    if (!key) return rows;
    return [...rows].sort((a,b) => {
      const x = a[key], y = b[key];
      if (x === null || y === null) return Number(x === null) - Number(y === null);
      return direction * (typeof x === 'number' ? x - y : x.localeCompare(y));
    });
  },
  match(rows, query, http, size) {
    const term = query.trim().toLowerCase();
    if (!term && !http && !size) return rows;
    return rows.filter(row => {
      const group = row.code === null ? 'missing' : String(Math.floor(row.code / 100));
      const bucket = row.length === null ? 'missing' : row.length ? 'positive' : 'empty';
      if ((http && http !== group) || (size && size !== bucket)) return false;
      return !term || Object.values(row).some(v => v !== null && String(v).toLowerCase().includes(term))
        || this.size(row.length).toLowerCase().includes(term);
    });
  },
  page(report, limit, action) {
    const pages = Math.ceil(report.matches.length / limit);
    const current = report.page;
    const requested = {first:0, prev:current-1, next:current+1, last:pages-1, size:0}[action] ?? current;
    const page = Math.max(0, Math.min(pages-1, requested));
    const start = page * limit;
    return {page, pages, start, rows:report.matches.slice(start, start + limit)};
  },
  normalize(input) {
    const rows = [];
    const text = v => typeof v === 'string' && v.trim() ? v : null;
    function number(v) {
      if (typeof v === 'string' && /^\d+$/.test(v)) v = Number(v);
      return Number.isSafeInteger(v) && v >= 0 ? v : null;
    }
    if (!Array.isArray(input)) return { rows, malformed: 0, invalid: true };
    for (const item of input) {
      const r = typeof item === 'string' ? {url:item} : item;
      if (!text(r?.url)) continue;
      rows.push({
        url:r.url, code:number(r.code ?? r.status), length:number(r.length),
        words:number(r.words), lines:number(r.lines), content_type:text(r.content_type ?? r['content-type']),
        redirect:text(r.redirect ?? r.redirectlocation), host:text(r.host), timestamp:text(r.timestamp)
      });
    }
    return {rows, malformed:input.length - rows.length};
  }
};

// Never serialize the job or result envelope. Only normalized display fields
// are public. Omit URL credentials, query strings and fragments in both formats.
SavedResults.cleanExportField = function(value, key) {
  if (typeof value !== 'string') return value ?? null;
  const token = globalThis.sessionStorage?.getItem('vapt_api_token');
  if (token && value.includes(token)) return '[redacted]';
  if (/^(url|redirect)$/.test(key)) {
    value = value.split(/[?#]/,1)[0];
    if (/^[a-z][a-z0-9+.-]*:/i.test(value) && !SavedResults.link(value)) return '[redacted]';
  }
  if (/(?:bearer\s|authorization:|(?:token|password|secret|api[_-]?key)\s*[:=]|file:|(?:^|\s)[a-z]:[\\/]|\\\\|(?:^|\s)\/(?:private|data|home|root|tmp|etc|app|var|opt|usr|Users|srv|mnt)\/|\/\/[^/\s]+@)/i.test(value)) return '[redacted]';
  return value;
};

SavedResults.serialize = function(job, rows, scope, format) {
  if (typeof job.id !== 'string' || !/^[a-zA-Z0-9_-]{1,80}$/.test(job.id) || !this.terminal.includes(job.status)
      || !['all','matching','page'].includes(scope) || !['json','csv'].includes(format)) throw Error();
  const fields = ['url','code','length','words','lines','content_type','redirect','host','timestamp'];
  const date = value => typeof value === 'string' && /^\d{4}-\d\d-\d\d[T ][\d:.+Z-]+$/.test(value) ? value : null;
  const meta = {job_id:job.id,status:job.status,created_at:date(job.created_at),finished_at:date(job.finished_at),scope,count:rows.length};
  const name = ['report',job.id,job.status,scope,rows.length].join('-') + '.' + format;
  const records = rows.map(r => Object.fromEntries(fields.map(k => [k,this.cleanExportField(r[k],k)])));
  if (format === 'json') return {name, data:JSON.stringify({...meta,records}), mime:'application/json'};
  function csv(value) {
    if (typeof value === 'number') return String(value);
    const text = value ?? '';
    const prefix = /^[\s\x00-\x1f]*[=+@-]|^[\t\r\n]/.test(text) ? "'" : '';
    return '"' + prefix + text.replaceAll('"','""') + '"';
  }
  const header = [...Object.keys(meta),...fields].join(',');
  const lines = records.map(r => [...Object.values(meta),...Object.values(r)].map(csv).join(','));
  return {name,data:[header,...lines,''].join('\r\n'),mime:'text/csv'};
};

SavedResults.scope = function(report, scope) {
  return {all:report.ordered, matching:report.matches, page:report.visible}[scope];
};
