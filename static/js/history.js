(() => {
  const root = document.querySelector("#module-history"),
    $ = (s) => root.querySelector(s);
  const esc = (v) =>
    String(v ?? "").replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c],
    );
  const opts = (a, selected) =>
    a
      .map(
        (x) =>
          `<option value="${esc(x)}" ${x === selected ? "selected" : ""}>${esc(x)}</option>`,
      )
      .join("");
  const palette = [
    "#ff607a",
    "#ffa45e",
    "#ffda75",
    "#42dbc0",
    "#7dbbff",
    "#a0acc0",
  ];
  let docs,
    levels,
    states,
    rows,
    shown,
    scope,
    loading = false,
    page = 0,
    key = "severity",
    dir = 1,
    dirty = false;
  const prev = window.switchTab;
  window.switchTab = (t) => {
    prev(t);
    root.classList.toggle("hidden", t !== "history");
    document
      .querySelector("#tab-history")
      .classList.toggle("active", t === "history");
    if (t === "history")
      document.querySelector("#tab-history").scrollIntoView({
        block: "nearest",
        inline: "nearest",
        behavior: "instant",
      });
    if (t === "history" && !docs && !loading) load();
  };
  async function api(path = "", options) {
    const r = await fetch("/api/history" + path, options);
    if (!r.ok)
      throw Error(
        r.status === 413
          ? "Archive capacity exceeded. Contact your administrator."
          : r.status === 409
            ? "Record changed. Copy edits and reload."
            : "Request failed. Check authorization and storage.",
      );
    return r.json();
  }
  async function load() {
    if (loading) return;
    loading = true;
    docs = null;
    root.innerHTML = '<p role="status">Loading assessments…</p>';
    try {
      const data = await api();
      levels = data.levels;
      states = data.statuses;
      docs = data.records.sort((a, b) => a.date.localeCompare(b.date));
      rows = docs.flatMap((a) =>
        a.findings.map((f) =>
          Object.assign(f, {
            assessment: a.id,
            name: a.name || a.id,
            date: a.date,
            status: f.status || "Unverified",
            severity: f.severity || "Unknown",
            category: f.category || "Uncategorized",
            owner: f.owner || "",
          }),
        ),
      );
      root.innerHTML = `<div class="hr-line"><div><small>ASSESSMENT ARCHIVE</small><h1>Results &amp; Findings</h1></div><button id="reloadRecords">Refresh</button></div>`;
      $("#reloadRecords").onclick = load;
      if (data.invalid_records) {
        root.insertAdjacentHTML("beforeend", '<p role="alert">Some stored records could not be read. Displaying available assessments.</p>');
      }
      if (!docs.length) {
        root.insertAdjacentHTML(
          "beforeend",
          data.invalid_records ? "<article>No readable assessments.</article>" : "<article>No assessments yet. Import a documented assessment to begin.</article>",
        );
        return;
      }
      setup();
    } catch {
      docs = null;
      root.innerHTML =
        '<article role="alert">Unable to load records. Check authorization and storage. <button>Retry</button></article>';
      $("button").onclick = load;
    } finally {
      loading = false;
    }
  }
  const choices = () =>
    docs
      .map(
        (a) =>
          `<option value="${a.id}">${esc(a.date || "Undated")} · ${esc(a.name || a.id)} (${a.id})</option>`,
      )
      .join("");
  const fields = ["category", "severity", "status", "owner"];
  function setup() {
    root.insertAdjacentHTML(
      "beforeend",
      `
 <form id="hrFilters"><label>Search<input type="search" maxlength="200" name="q" placeholder="Title, ID, notes…"></label>
 <label>Assessment<select name="assessment"><option value="">All assessments</option>${choices()}</select></label>
 <label>From<input name="from" type="date"></label><label>Through<input name="to" type="date"></label>
 ${fields.map((k) => `<label>${k}<select name="${k}"><option value="">All</option>${opts([...new Set(rows.map((f) => f[k]))].filter(Boolean).sort())}${k === "owner" ? '<option value=" ">Unassigned</option>' : ""}</select></label>`).join("")}
 <button type="reset">Clear all</button></form>
 <div id="hrCount" role="status"></div><div id="hrStats"></div><div id="hrCharts"></div>
 <article><div class="hr-line"><h2>Remediation tracker</h2><label>Rows<select id="hrSize">${opts(["10", "25", "50", "100"], localStorage.getItem("historySize"))}</select></label></div>
 <div id="hrTable" class="hr-scroll" tabindex="0"></div><div class="hr-line"><button id="backPage">Previous</button><span id="hrPage"></span><button id="nextPage">Next</button></div></article>
 <article><h2>Historical comparison</h2><p>Full assessments, independent of filters. IDs link observations across reports.</p>
 <div class="hr-grid"><label>Previous<select id="earlier">${choices()}</select></label><label>Current<select id="later">${choices()}</select></label></div><div id="comparison"></div></article>
 <article id="pdfTools"></article><dialog aria-label="Finding details" id="hrDetail"></dialog>`,
    );
    $("#later").selectedIndex = docs.length - 1;
    $("#earlier").selectedIndex = Math.max(0, docs.length - 2);
    $("#later").onchange = $("#earlier").onchange = compare;
    $("#hrFilters").onsubmit = (e) => e.preventDefault();
    $("#hrFilters").oninput = filter;
    $("#hrFilters").onreset = () => setTimeout(filter, 0);
    $("#hrSize").onchange = (e) => {
      localStorage.setItem("historySize", e.target.value);
      page = 0;
      table();
    };
    $("#backPage").onclick = () => {
      page--;
      table();
    };
    $("#nextPage").onclick = () => {
      page++;
      table();
    };
    $("#hrTable").onclick = (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      if (b.dataset.key) {
        dir = key === b.dataset.key ? -dir : 1;
        key = b.dataset.key;
        page = 0;
        table();
        $('#hrTable [data-key="' + key + '"]').focus();
      } else detail(shown[+b.dataset.row]);
    };
    filter();
    compare();
    pdfTools();
  }
  const count = (list, k, v) => list.reduce((n, f) => n + (f[k] === v), 0);
  const progress = (list) =>
    list.length
      ? Math.round((100 * count(list, "status", "Resolved")) / list.length) +
        "%"
      : "—";
  function filter() {
    const p = Object.fromEntries(new FormData($("#hrFilters")));
    const active = Object.entries(p).filter(([, v]) => v);
    const q = p.q.trim().toLowerCase();
    scope = docs.filter(
      (a) =>
        (!p.assessment || a.id === p.assessment) &&
        (!p.from || a.date >= p.from) &&
        (!p.to || (a.date && a.date <= p.to)),
    );
    const ids = new Set(scope.map((a) => a.id));
    shown = rows.filter(
      (f) =>
        ids.has(f.assessment) &&
        fields.every(
          (k) => !p[k] || f[k] === (k === "owner" && p[k] === " " ? "" : p[k]),
        ) &&
        (!q ||
          Object.values(f).some((v) => String(v).toLowerCase().includes(q))),
    );
    if (q || fields.some((k) => p[k])) {
      const matches = new Set(shown.map((f) => f.assessment));
      scope = scope.filter(
        (a) =>
          matches.has(a.id) ||
          (!a.findings.length &&
            !fields.some((k) => p[k]) &&
            (a.name + " " + a.id).toLowerCase().includes(q)),
      );
    }
    $("#hrCount").textContent =
      (p.from > p.to && p.to ? "Invalid date range · " : "") +
      shown.length +
      " findings · " +
      (active
        .map(([k, v]) => k + " = " + (v.trim() || "Unassigned"))
        .join(" · ") || "All records");
    const stats = {
      Assessments: scope.length,
      "Asset records": scope.reduce((n, a) => n + a.assets.length, 0),
      Findings: shown.length,
      Critical: count(shown, "severity", "Critical"),
      High: count(shown, "severity", "High"),
      Open: count(shown, "status", "Open"),
      Resolved: count(shown, "status", "Resolved"),
      "Accepted risks": count(shown, "status", "Accepted risk"),
    };
    $("#hrStats").innerHTML = Object.entries(stats)
      .map(
        ([label, n], i) =>
          `<article>${label}<strong style="color:${palette[i - 3] && i < 5 ? palette[i - 3] : "var(--green)"}">${n}</strong></article>`,
      )
      .join("");
    charts();
    page = 0;
    table();
  }
  function charts() {
    const dates = new Map(),
      cats = new Map();
    for (const a of scope) {
      const d = a.date || "Undated";
      if (!dates.has(d)) dates.set(d, [0, 0]);
      dates.get(d)[0]++;
    }
    for (const f of shown) {
      cats.set(f.category, (cats.get(f.category) || 0) + 1);
      if (levels.indexOf(f.severity) < 2) dates.get(f.date || "Undated")[1]++;
    }
    function panel(title, entries, colors = [], donut = false) {
      const timeline = title.endsWith("by date");
      const undated =
        timeline && entries[0]?.[0] === "Undated" ? entries.shift() : null;
      if (entries.length > 32) {
        const other = timeline
          ? entries.splice(0, entries.length - 31)
          : entries.splice(31);
        const group = [
          timeline ? "Earlier dates" : "Other categories",
          other.reduce((n, e) => n + e[1], 0),
        ];
        if (timeline) entries.unshift(group);
        else entries.push(group);
      }
      if (undated) entries.push(undated);
      const max = Math.max(1, ...entries.map((e) => e[1]));
      const dated = entries.filter(([label]) => /^\d{4}-/.test(label));
      const peak = Math.max(1, ...dated.map((e) => e[1]));
      const points = dated.map(([d, n], i) => [
        dated.length === 1 ? 140 : 12 + (i * 256) / (dated.length - 1),
        90 - (75 * n) / peak,
        d,
        n,
      ]);
      const line =
        timeline && points.length
          ? `<svg viewBox="0 0 280 105" role="img" aria-label="${title}, chronological observations"><path d="M10 90H270" stroke="#496174"/><polyline fill="none" stroke="#00d4ff" stroke-width="2" points="${points.map(([x, y]) => x + "," + y).join(" ")}"/>${points.map(([x, y, d, n]) => `<circle cx="${x}" cy="${y}" r="5" fill="#00ff8c"><title>${d} · ${n}</title></circle>`).join("")}</svg>`
          : "";
      let sum = 0;
      const stops = entries
        .map(([, n], i) => {
          const start = sum;
          sum += (100 * n) / (shown.length || 1);
          return colors[i] + " " + start + "% " + sum + "%";
        })
        .join(",");
      return `<article><h3>${title}</h3>${line}${donut && shown.length ? `<div class="hr-ring" style="background:conic-gradient(${stops})"><b>${shown.length}</b></div>` : ""}<div class="hr-bars">${entries.map(([label, n], i) => `<div tabindex="0" title="${esc(label)} · ${n} of ${donut ? shown.length : "peak " + max}" aria-label="${esc(label)} · ${n}"><span>${esc(label)}</span><i style="width:${(100 * n) / max}%;background:${colors[i] || "var(--green)"}"></i><b>${n}</b></div>`).join("") || "No records"}</div></article>`;
    }
    const status = (s) => [s, count(shown, "status", s)];
    $("#hrCharts").innerHTML =
      panel(
        "Severity distribution",
        levels.map((s) => [s, count(shown, "severity", s)]),
        palette,
        true,
      ) +
      panel(
        "Assessments by date",
        [...dates].map(([d, v]) => [d, v[0]]),
      ) +
      panel(
        "Documented categories",
        [...cats].sort((a, b) => b[1] - a[1]),
      ) +
      panel(
        "Remediation · " + progress(shown) + " resolved",
        states.map(status),
      ) +
      panel("Open vs resolved", ["Open", "Resolved"].map(status), [
        palette[1],
        palette[3],
      ]) +
      panel(
        "Critical + high by date",
        [...dates].filter(([d]) => d !== "Undated").map(([d, v]) => [d, v[1]]),
      );
  }
  const columns = {
    id: "ID",
    title: "Finding",
    name: "Assessment",
    severity: "Severity",
    owner: "Owner",
    due: "Due",
    status: "Status",
  };
  function table() {
    const size = +$("#hrSize").value,
      start = page * size;
    const collator = new Intl.Collator(undefined, { numeric: true });
    shown.sort(
      (a, b) =>
        dir *
        (key === "severity"
          ? levels.indexOf(a[key]) - levels.indexOf(b[key])
          : collator.compare(a[key] || "", b[key] || "")),
    );
    $("#hrTable").innerHTML = shown.length
      ? `<table><thead><tr>${Object.entries(columns)
          .map(
            ([k, label]) =>
              `<th aria-sort="${key === k ? (dir === 1 ? "ascending" : "descending") : "none"}"><button data-key="${k}">${label}${key === k ? (dir === 1 ? " ↑" : " ↓") : ""}</button></th>`,
          )
          .join("")}</tr></thead><tbody>${shown
          .slice(start, start + size)
          .map(
            (f, i) =>
              `<tr>${Object.keys(columns)
                .map(
                  (k) =>
                    `<td>${k === "id" ? `<button data-row="${start + i}">${f.id}</button>` : k === "severity" ? `<b style="color:${palette[levels.indexOf(f.severity)]}">${f.severity}</b>` : esc(f[k] || "—")}</td>`,
                )
                .join("")}</tr>`,
          )
          .join("")}</tbody></table>`
      : "No matching findings";
    $("#hrPage").textContent = shown.length
      ? `${start + 1}–${Math.min(start + size, shown.length)} of ${shown.length}`
      : "0";
    $("#backPage").disabled = !page;
    $("#nextPage").disabled = start + size >= shown.length;
  }
  window.addEventListener("beforeunload", (e) => {
    if (dirty) {
      e.preventDefault();
      e.returnValue = true;
    }
  });
  let requestId = 0;
  async function detail(f) {
    const dialog = $("#hrDetail"),
      url = "/" + f.assessment + "/" + f.id,
      seq = ++requestId;
    dialog.innerHTML = `<div class="hr-line"><small>${f.id} / ${esc(f.name)}</small><button id="closeDetail">Close</button></div><h2>${esc(f.title || "Untitled")}</h2>
 ${["description", "severity", "category", "impact", "recommendation", "created", "updated"].map((k) => `<h4>${k}</h4><p>${esc(f[k] || "—")}</p>`).join("")}
 <form><label>Status<select name="status" required>${f.status === "Unverified" ? '<option value="">Select status</option>' : ""}${opts(states.slice(0, -1), f.status)}</select></label>
 <label>Assigned owner<input name="owner" maxlength="120" value="${esc(f.owner)}"></label>
 <label>Due date<input type="date" name="due" value="${esc(f.due)}"></label>
 ${["notes", "verification"].map((k) => `<label>${k === "notes" ? "Remediation" : "Verification"} notes<textarea maxlength="4000" name="${k}">${esc(f[k])}</textarea></label>`).join("")}
 <button>Save changes</button><p role="alert"></p></form><h3>Administrative history · latest 100</h3><section>Loading…</section>`;
    let saving = false;
    const form = dialog.querySelector("form");
    dirty = false;
    form.oninput = () => (dirty = true);
    dialog.oncancel = (e) => {
      e.preventDefault();
      $("#closeDetail").click();
    };
    $("#closeDetail").onclick = () => {
      if (!saving && (!dirty || confirm("Discard unsaved changes?"))) {
        dirty = false;
        dialog.close();
      }
    };
    form.onsubmit = async (e) => {
      e.preventDefault();
      const input = Object.fromEntries(new FormData(form));
      input.owner = input.owner.trim();
      if (
        saving ||
        (input.status !== f.status &&
          !confirm("Change status to " + input.status + "?"))
      )
        return;
      saving = true;
      for (const el of form.elements) el.disabled = true;
      try {
        const result = await api(url, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...input, revision: f.revision || 0 }),
        });
        Object.assign(f, result);
        dirty = false;
        dialog.close();
        const owner = $("#hrFilters select[name=owner]");
        const last = owner.value;
        owner.innerHTML =
          '<option value="">All</option>' +
          opts([...new Set(rows.map((f) => f.owner))].filter(Boolean).sort()) +
          '<option value=" ">Unassigned</option>';
        owner.value = last;
        filter();
        compare();
        toast("Remediation saved");
      } catch (err) {
        form.querySelector("p").textContent = err.message;
        saving = false;
        for (const el of form.elements) el.disabled = false;
      }
    };
    dialog.showModal();
    const history = dialog.querySelector("section");
    try {
      const log = await api(url);
      if (seq === requestId)
        history.textContent =
          log
            .map((x) =>
              [
                x.updated,
                x.status,
                x.owner,
                x.due,
                x.notes,
                x.verification,
              ].join(" · "),
            )
            .join("\n\n") || "No edits";
    } catch {
      history.textContent = "History unavailable. Reopen to retry.";
    }
  }
  let comparison;
  function compare() {
    const a = docs[$("#earlier").selectedIndex],
      b = docs[$("#later").selectedIndex],
      el = $("#comparison");
    comparison = null;
    if (a === b || (a.date && b.date && a.date > b.date)) {
      el.textContent =
        "Select two different assessments in chronological order.";
      return;
    }
    const before = new Map(a.findings.map((f) => [f.id, f])),
      after = new Map(b.findings.map((f) => [f.id, f]));
    const changes = [];
    for (const id of new Set([...before.keys(), ...after.keys()])) {
      const x = before.get(id),
        y = after.get(id);
      const outcome =
        !y || !a.date || !b.date || y.status === "Unverified"
          ? "Unverified"
          : !x
            ? "New"
            : x.status === "Unverified"
              ? "Unverified"
              : y.status === "Resolved" &&
                  ["Open", "In progress", "Pending verification"].includes(
                    x.status,
                  )
                ? "Resolved"
                : "Persistent";
      changes.push([
        id,
        x?.status || "Unverified",
        y?.status || "Unverified",
        outcome,
      ]);
    }
    const metrics = [
      ["Findings", a.findings.length, b.findings.length],
      ...levels.map((s) => [
        s,
        ...[a, b].map((d) => count(d.findings, "severity", s)),
      ]),
      ["Resolved share", progress(a.findings), progress(b.findings)],
    ];
    const summary = ["New", "Resolved", "Persistent", "Unverified"]
      .map((s) => s + " " + changes.filter((r) => r[3] === s).length)
      .join(" · ");
    for (const row of metrics) {
      const delta = parseInt(row[2], 10) - parseInt(row[1], 10);
      row.push(
        Number.isNaN(delta)
          ? "Unverified"
          : (delta > 0 ? "+" : "") +
              delta +
              (row[0] === "Resolved share" ? " pp" : ""),
      );
    }
    comparison = { a, b, changes, metrics, summary };
    el.innerHTML = `<div class="hr-grid">${[a, b].map((d, i) => `<article><strong>${esc(d.name || d.id)}</strong>${d.date || "Unverified"}<p>${metrics.map((r) => r[0] + " " + r[i + 1] + (i ? " (" + r[3] + ")" : "")).join(" · ")}</p></article>`).join("")}</div><p>Change ${b.findings.length - a.findings.length} · ${summary}</p><div class="hr-scroll" tabindex="0"></div><div class="hr-line"><button>Back</button><span></span><button>More</button></div>`;
    let offset = 0;
    const [back, next] = el.querySelectorAll("button");
    function render() {
      el.querySelector(".hr-scroll").innerHTML =
        "<table><tr><th>ID</th><th>Previous</th><th>Current</th><th>Outcome</th></tr>" +
        changes
          .slice(offset, offset + 25)
          .map(
            (r) =>
              "<tr>" +
              r.map((v) => "<td>" + esc(v) + "</td>").join("") +
              "</tr>",
          )
          .join("") +
        "</table>";
      back.disabled = !offset;
      next.disabled = offset + 25 >= changes.length;
      el.querySelector("span").textContent = changes.length
        ? offset +
          1 +
          "–" +
          Math.min(offset + 25, changes.length) +
          " of " +
          changes.length
        : "No findings";
    }
    back.onclick = () => {
      offset -= 25;
      render();
    };
    next.onclick = () => {
      offset += 25;
      render();
    };
    render();
  }
  // Apply the same export boundary to every free text field, including branding.
  function safe(value) {
    let s = String(value ?? "").normalize("NFKC");
    const token = sessionStorage.getItem("vapt_api_token")?.normalize("NFKC");
    if (token) s = s.split(token).join("[redacted]");
    if (
      /basic\s|passcode|passphrase|access[ _-]?key|\bpin\b|password|passwd|secret|credential|authorization|bearer|token|api[ _-]?key|private key|pwd\s*[:=]|cookie|[\\/]|\S+:\S+@|[\w+-]{30,}/i.test(
        s,
      )
    )
      return "[redacted]";
    return esc(s || "—");
  }
  const printStyle = `
@page{size:A4;margin:22mm 17mm;@top-left{content:"ASSESSMENT    /    RECORDS";color:#246559;font:9pt Arial}@bottom-right{content:"Page " counter(page) " of " counter(pages);font:9pt Arial}}
@page:first{margin:0;@top-left{content:none}@bottom-right{content:none}}
*{box-sizing:border-box;print-color-adjust:exact}
body{margin:0;color:#102941;font:11pt/1.5 Arial;background:white;overflow-wrap:anywhere}
header{background:#102941;color:white;padding:26mm 18mm;min-height:295mm;break-after:page;border-top:7mm solid #50edbd}
header img{max-width:60mm;max-height:22mm}header h1{margin-top:42mm;font-size:28pt}header b{color:#70ffce}
h2,h3{break-after:avoid;color:#15594f}h2{border-bottom:2px solid #58deb3;padding-bottom:3mm}
p{white-space:pre-wrap}table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:9pt}
td,th{border-bottom:1px solid #cddeda;text-align:left;padding:2mm}th{background:#143554;color:white}tr{break-inside:avoid}
section{break-before:page}em{font-style:normal;border-radius:4px;padding:1mm 2mm}
@media screen{body{padding:4%;max-width:210mm;margin:auto}header{min-height:auto;padding:8%}header h1{margin-top:1em}}
`;
  function pdfTools() {
    const el = $("#pdfTools");
    el.innerHTML = `<h2>PDF reports</h2><p>Uses filtered records or the full comparison pair. Review redactions before printing.</p><form>
 <label>Report type<select name="type">${opts(["Executive summary", "Detailed assessment", "Remediation", "Historical comparison"])}</select></label>
 ${["Organization", "Report title", "Prepared by", "Assessment date", "Version", "Classification"].map((n, i) => `<label>${n}<input maxlength="100" name="m${i}" type="${i === 3 ? "date" : "text"}" value="${["", "", "", "", "1.0", "Confidential"][i]}"></label>`).join("")}
 <label>Approved logo · PNG or JPEG<input type="file" accept="image/png,image/jpeg" name="logo"></label>
 <label>Executive summary<textarea name="summary" maxlength="4000"></textarea></label><button>Preview report</button></form><p role="alert"></p>
 <dialog aria-label="Report preview"><div class="hr-line"><button type="button">Close preview</button><button type="button">Print / Save as PDF</button></div><iframe title="PDF preview"></iframe></dialog>`;
    const dialog = el.querySelector("dialog"),
      frame = el.querySelector("iframe");
    const [close, print] = dialog.querySelectorAll("button");
    close.onclick = () => dialog.close();
    print.onclick = () => frame.contentWindow.print();
    el.querySelector("form").onsubmit = async (e) => {
      e.preventDefault();
      const p = Object.fromEntries(new FormData(e.target)),
        error = el.querySelector("[role=alert]");
      error.textContent = "";
      const c = p.type === "Historical comparison" ? comparison : null;
      if (!c && p.type === "Historical comparison") {
        error.textContent = "Choose a valid comparison pair first.";
        return;
      }
      const assessments = c ? [c.a, c.b] : scope,
        items = c ? c.b.findings : shown;
      if (!assessments.length) {
        error.textContent = "No matching assessments.";
        return;
      }
      if (
        Math.max(items.length, c?.changes.length || 0, assessments.length) > 500
      ) {
        error.textContent =
          "Preview supports up to 500 entries. Narrow the selection before exporting.";
        return;
      }
      let logo = "";
      if (p.logo.size) {
        try {
          if (
            p.logo.size > 1500000 ||
            !["image/png", "image/jpeg"].includes(p.logo.type)
          )
            throw Error();
          const bitmap = await createImageBitmap(p.logo);
          const canvas = document.createElement("canvas"),
            scale = Math.min(1, 600 / bitmap.width, 240 / bitmap.height);
          canvas.width = bitmap.width * scale;
          canvas.height = bitmap.height * scale;
          canvas
            .getContext("2d")
            .drawImage(bitmap, 0, 0, canvas.width, canvas.height);
          bitmap.close();
          logo = '<img alt="Logo" src="' + canvas.toDataURL() + '">';
        } catch {
          error.textContent = "Use a valid PNG or JPEG under 1.5 MB.";
          return;
        }
      }
      function grid(headers, entries) {
        return (
          "<table><thead><tr>" +
          headers.map((h) => "<th>" + h + "</th>").join("") +
          "</tr></thead><tbody>" +
          entries
            .map(
              (r) =>
                "<tr>" +
                r.map((x) => "<td>" + safe(x) + "</td>").join("") +
                "</tr>",
            )
            .join("") +
          "</tbody></table>"
        );
      }
      const sections = new Map();
      sections.set(
        "Executive summary",
        `<p>${safe(p.summary || "Review outstanding actions with assigned owners and document verification before closure.")}</p><b>${items.length} findings · ${progress(items)} resolved</b>`,
      );
      sections.set(
        "Documented scope",
        assessments
          .map(
            (a) =>
              `<h3>${safe(a.name || a.id)} · ${safe(a.date)}</h3><p>${safe(a.scope)}</p><p>${a.assets.map(safe).join(", ")}</p>`,
          )
          .join(""),
      );
      sections.set(
        "Severity statistics",
        levels
          .map((s, i) => {
            const n = count(items, "severity", s);
            return `<p>${s} · ${n} <span style="display:inline-block;background:${palette[i]};height:3mm;width:${(65 * n) / (items.length || 1)}%"></span></p>`;
          })
          .join(""),
      );
      if (c)
        sections.set(
          "Historical comparison",
          "<p>" +
            c.summary +
            " · Statistics refer to current assessment.</p>" +
            grid(["Metric", "Previous", "Current", "Change"], c.metrics) +
            grid(["ID", "Previous", "Current", "Outcome"], c.changes),
        );
      sections.set(
        "Findings summary",
        grid(
          ["Assessment", "ID", "Title", "Severity", "Status"],
          items.map((f) => [f.name, f.id, f.title, f.severity, f.status]),
        ),
      );
      if (p.type === "Detailed assessment")
        sections.set(
          "Detailed findings",
          items
            .map(
              (f) =>
                `<h3><em style="background:${palette[levels.indexOf(f.severity)]}">${f.severity}</em> ${safe(f.id)} · ${safe(f.title)}</h3><p>${safe(f.name)} · ${safe(f.category)} · ${safe(f.created)}</p><p>${safe(f.description)}</p><p>Impact · ${safe(f.impact)}</p>`,
            )
            .join(""),
        );
      if (p.type !== "Executive summary") {
        sections.set(
          "Remediation recommendations",
          items
            .map(
              (f) =>
                `<p><b>${safe(f.name)} · ${safe(f.id)}</b> ${safe(f.recommendation)}</p>`,
            )
            .join(""),
        );
        sections.set(
          "Remediation tracker",
          grid(
            ["Assessment", "ID", "Owner", "Due", "Status"],
            items.map((f) => [f.name, f.id, f.owner, f.due, f.status]),
          ) +
            items
              .filter((f) => f.notes || f.verification)
              .map(
                (f) =>
                  `<p><b>${safe(f.name)} · ${safe(f.id)} · ${safe(f.updated)}</b><br>Notes · ${safe(f.notes)}<br>Verification · ${safe(f.verification)}</p>`,
              )
              .join(""),
        );
      }
      sections.set(
        "Conclusion",
        "Missing evidence is unverified. Confirm remediation with the responsible owner.",
      );
      print.disabled = true;
      frame.onload = () => (print.disabled = false);
      frame.srcdoc = `<!doctype html><html><head><meta charset="utf-8"><title>Assessment report</title><style>${printStyle}</style></head><body>
 <header>${logo}<p><b>${safe(p.m0)}</b></p><h1>${safe(p.m1 || p.type)}</h1><p>${p.type} · Version ${safe(p.m4)}</p><b>${safe(p.m5)}</b><p>For authorized recipients only. Do not redistribute.</p></header>
 <h2>Document information</h2><p>Generated (UTC) ${new Date().toISOString().slice(0, 10)} · Prepared by ${safe(p.m2)} · Assessment date ${safe(p.m3 || assessments.at(-1).date)}</p><h2>Table of contents</h2><ol>${[...sections.keys()].map((k) => "<li>" + k + "</li>").join("")}</ol>
 <section>${[...sections].map(([k, v]) => "<h2>" + k + "</h2>" + v).join("")}</section></body></html>`;
      dialog.showModal();
    };
  }
})();
