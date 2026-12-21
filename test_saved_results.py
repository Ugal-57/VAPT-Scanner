"""Synthetic stored reports only. Node runs the same browser model without network access."""
import json
import subprocess
import sys
import types
from pathlib import Path

cors = types.ModuleType("flask_cors")
cors.CORS = lambda *a, **kw: None
sys.modules.setdefault("flask_cors", cors)
import app


def javascript(source):
    model = Path(__file__).with_name("static").joinpath("js/saved-results.js").read_text()
    return subprocess.run(["node", "-e", model + """
const assert = require('node:assert/strict'), S = SavedResults;
(async () => {
""" + source + "\n})();"], check=True, text=True, capture_output=False)


def test_history_order_identity_and_failure():
    javascript("""
    let current, pending = [];
    const select = id => S.select(id, 'hostscan', () => new Promise(resolve => pending.push(resolve)),
      (message, job) => current = job?.id || message);
    const send = (i,id) => pending[i]({ok:!!id,json:()=>({id,type:'hostscan',status:'partial'})});
    for (const early of [true,false]) for (const bad of [0,1,2]) {
      pending = [];
      const a=select('A'), b=select('B');
      assert.match(current,/Loading/);
      if (early) {send(0,'A'); await a; assert.match(current,/Loading/);}
      send(1,bad===1?null:'B'); await b;
      if (!early) {send(0,bad===2?null:'A'); await a;}
      assert.equal(current.startsWith('Report unavailable'),bad===1);
      if (bad!==1) assert.equal(current,'B');
    }
    pending=[];
    const jobs=['A','B','C','C'].map(select);
    ['A','B','C','wrong'].forEach((id,i)=>send(i,id));
    await Promise.all(jobs);
    assert.match(current,/unavailable/);
    await select('');
    assert.match(current,/unavailable/);
    """)


def test_saved_rows_links_and_duplicates():
    javascript("""
    const row={url:'https://fixture.invalid/Ω',length:0,words:'0',lines:true};
    const input=[null,[],{},row,row,{...row,code:301},'legacy','', {url:[]},{url:'<img>',words:{}}];
    const original=JSON.stringify(input), {rows,malformed}=S.normalize(input);
    assert.equal(malformed,5);
    assert.equal(rows.length,5);
    assert.equal(rows[0].words,0);
    assert.equal(rows[0].lines,null);
    assert.equal(rows[2].code,301);
    assert.equal(rows[3].length,null);
    assert.equal(rows[4].words,null);
    assert.equal(JSON.stringify(input),original);
    assert(S.normalize({}).invalid);
    for (const bad of ['javascript:alert(1)','http:///a','https://','//a','https://user:pwd@a','data:text/html,a','https://x y']) assert(!S.link(bad));
    assert(S.link(row.url) && S.link('http://localhost'));
    """)


def test_saved_jsonl_neighbors(tmp_path):
    p = tmp_path / "fixture"
    p.write_text('{"template-id":"a"}\nnull\n[]\n{"info":[]}\n{"info":{"classification":1}}\n{"template-id":1}\n{\n{"template-id":"b"}')
    rows, skipped = app._nuclei_findings_from_jsonl(p, "fixture")
    assert skipped == 6 and len(rows) == 2


def test_saved_ffuf_nulls_and_distinct_rows(tmp_path):
    p = tmp_path / "fixture"
    row = dict(url="fixture", status=200, length=0, words=False)
    p.write_text(json.dumps(dict(results=[row, [], dict(row, status=301), row])))
    report = {}
    rows, error = app._parse_ffuf_json_file(p, report)
    assert report == {"malformed": 1} and error
    assert [r["code"] for r in rows] == ["200", "301", "200"]
    assert rows[0]["words"] is rows[0]["lines"] is None
    assert rows[0]["length"] == 0


def test_saved_history_lifecycle_and_retention(monkeypatch):
    monkeypatch.setattr(app, "jobs", {})
    monkeypatch.setattr(app, "MAX_JOB_RETENTION", 1)
    for status in app.TERMINAL_STATES:
        jid = app.new_job("commondir", "fixture")
        job = app.jobs[jid]
        assert len(app.jobs) == 1 and job["finished_at"] is None
        app.set_job_status(jid, "running")
        assert job["finished_at"] is None
        app.set_job_status(jid, status)
        first = job["finished_at"]
        app.set_job_status(jid, status)
        assert first and first == job["finished_at"]


def test_saved_stop_pending_and_download(monkeypatch, tmp_path):
    monkeypatch.setattr(app, "jobs", {})
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture")
    jid = app.new_job("hostscan", "fixture")
    client = app.app.test_client()
    base = "/api/jobs/" + jid
    headers = {"Authorization": "Bearer fixture"}
    assert client.post(base + "/stop", headers=headers).status_code == 200
    def status():
        return client.get(base + "/status", headers=headers).json
    assert status()["result_pending"] and not status()["finished_at"]
    rows = [dict(code="200", url="fixture", redirect="/next")]
    path = str(tmp_path / "file")
    assert app._save_text_report(path, []) is None
    assert app._save_text_report(path, rows, True) == path
    assert app._save_text_report(path, rows) is None
    app.set_job_status(jid, "completed", dict(findings=rows, output_file=path))
    assert status()["status"] == "stopped" and status()["report_available"]
    assert not status()["result_pending"] and status()["finished_at"]
    assert b'"done": true' in client.get(base + "/stream", headers=headers).data
    Path(path).unlink()
    assert not status()["report_available"]


def test_saved_page_bounds_and_identity():
    javascript("""
    for(const n of [0,1,100,101,25000]) for(const limit of [25,50,100]) {
      const report={matches:Array.from({length:n},(_,i)=>i),page:0};
      let output=[];
      do {
        const view=S.page(report,limit);
        assert(view.rows.length<=limit);
        output.push(...view.rows);
        if(view.page+1>=view.pages) break;
        report.page=S.page(report,limit,'next').page;
      } while(true);
      assert.deepEqual(output,report.matches);
      report.matches=[];
      assert.equal(S.page(report,limit).page,0);
    }
    """)


def test_saved_search_and_sort():
    javascript("""
    const {rows}=S.normalize([{url:'[Ω]',length:10},{url:'B',length:2},{url:'C',length:2},'D']);
    assert.equal(S.match(rows,'[ω]')[0],rows[0]);
    assert.equal(S.match(rows,'.*').length,0);
    assert.equal(S.match(rows,''),rows);
    assert.deepEqual(S.order(rows,'length',1),[rows[1],rows[2],rows[0],rows[3]]);
    assert.deepEqual(S.order(rows,'length',-1),rows);
    assert.equal(S.order(rows,'',1),rows);
    assert.equal(rows[0].length,10);
    """)


def test_saved_filter_combinations():
    javascript("""
    const {rows}=S.normalize(['legacy', {url:'one',code:200,length:0},{url:'two',code:301,length:3}]);
    assert.deepEqual(S.match(rows,'','missing','missing'),[rows[0]]);
    assert.deepEqual(S.match(rows,'o','2','empty'),[rows[1]]);
    assert.equal(S.match(rows,'','3','empty').length,0);
    assert.deepEqual(S.match(S.order(rows,'length',-1),'o','','positive'),[rows[2]]);
    assert.equal(S.match(rows,'','',''),rows);
    """)


def test_export_authenticated_and_pending(monkeypatch):
    monkeypatch.setattr(app, "jobs", {})
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture")
    jid = app.new_job("commondir", "fixture")
    client = app.app.test_client()
    path = "/api/jobs/" + jid + "/report-access"
    assert client.get(path).status_code == 401
    headers = {"Authorization": "Bearer fixture"}
    assert client.get(path, headers=headers).status_code == 409
    app.set_job_status(jid, "failed", dict(findings=[], private="hidden"))
    response = client.get(path, headers=headers)
    assert response.json == dict(id=jid, status="failed")
    assert response.headers["Cache-Control"] == "no-store"


def test_export_unicode_formula_and_redaction(tmp_path):
    import csv
    target = tmp_path / "export.csv"
    javascript(r"""
    const job={id:'sample',status:'partial',scan_dir:'/tmp/PRIVATE'};
    const {rows}=S.normalize([{url:'https://fixture.invalid/path?token=PRIVATE',length:0,words:null,
      host:' =1',content_type:'a,"Ω"\nnext',redirect:'file:///tmp/PRIVATE',private:'PRIVATE'},
      'https://user:PRIVATE@fixture.invalid', '/home/PRIVATE', 'Bearer PRIVATE']);
    const j=S.serialize(job,rows,'all','json');
    assert(!j.data.includes('PRIVATE'));
    const parsed=JSON.parse(j.data);
    assert.equal(parsed.count,4);
    assert.equal(parsed.records[0].url,"https://fixture.invalid/path");
    assert.equal(parsed.records[0].length,0);
    assert.equal(parsed.records[0].words,null);
    assert.equal(parsed.status,'partial');
    assert.throws(()=>S.serialize({...job,id:'../bad'},rows,'all','csv'));
    const csv=S.serialize(job,rows,'all','csv');
    assert(!csv.data.includes('PRIVATE'));
    require('fs').writeFileSync(""" + json.dumps(str(target)) + ",csv.data);")
    with target.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 4 and rows[0]["content_type"] == 'a,"Ω"\nnext'
    assert rows[0]["host"] == "' =1" and rows[0]["length"] == "0"
    assert rows[0]["words"] == "" and rows[0]["status"] == "partial"


def test_export_scope_order_and_empty():
    javascript("""
    const {rows}=S.normalize(Array.from({length:120},(_,length)=>({url:'fixture',length,code:length<90?200:301})));
    const ordered=S.order(rows,'length',-1);
    const report={ordered,matches:S.match(ordered,'','2'),page:1};
    report.visible=S.page(report,50).rows;
    const job={id:'fixture',status:'failed'};
    for (const [scope,n,first] of [['all',120,119],['matching',90,89],['page',40,39]]) {
      const file=S.serialize(job,S.scope(report,scope),scope,'json');
      const data=JSON.parse(file.data);
      assert.equal(data.count,n);
      assert.equal(data.records[0].length,first);
      assert.equal(data.status,'failed');
    }
    assert.equal(JSON.parse(S.serialize(job,[],'matching','json').data).count,0);
    assert.equal(S.serialize(job,[],'matching','csv').data.trim().split('\\n').length,1);
    """)


def browser_function(begin, end):
    source = Path(__file__).with_name("static").joinpath("js/app.js").read_text()
    start = source.index(begin)
    return source[start:source.index(end, start)]


def test_dashboard_history_pending_identity_and_terminal_states():
    javascript("""
    for (const status of ['completed','partial','stopped','CANCELLED','TIMED_OUT','failed']) {
      const job={id:'job',type:'commondir',status,result:{findings:[]}};
      for(const variant of [job,{...job,result_pending:true},{...job,id:null},{...job,type:'hostscan'}]) {
        let last;
        await S.select('job','commondir',async()=>({ok:true,json:async()=>variant}),
          (message, data)=>last=data || message);
        if (variant===job) assert.equal(last.status,status);
        else assert.equal(typeof last,'string');
      }
    }
    """)


def test_dashboard_export_race_and_denial():
    javascript(browser_function("async function exportReport", "function downloadCommonFindings") + """
    const job={id:'one',status:'partial'}, panel={value:'page'};
    const state={reportJob:job,commonResults:{visible:[],valid:true}};
    let resolve, clicks=0;
    const fetch=()=>new Promise(r=>resolve=r);
    const document={getElementById:()=>panel,createElement:()=>({click(){clicks++}})};
    const exporting=exportReport('json');
    await exportReport('csv');
    state.commonResults={visible:[],valid:true};
    resolve({ok:true,json:()=>job});
    await exporting;
    assert.equal(clicks,0);
    const denied=exportReport('csv');
    resolve({ok:false,json:()=>job});
    await denied;
    assert.match(panel.textContent,/unavailable/);
    assert.equal(clicks,0);
    """)


def test_dashboard_stream_completion_during_history():
    javascript(browser_function("function streamCommonJob", "function commonScanStatusLabel") + """
    let stream, rendered=0;
    class EventSource {constructor(){stream=this} close(){}}
    const document={getElementById:()=>({style:{}})}, state={commonJob:{id:'B'},hostscanJob:{id:'B'}};
    const removeCursor=()=>{}, stopElapsed=()=>{}, refreshHistory=()=>{},loadCommonDirResults=()=>rendered++;
    S.selection={};
    streamCommonJob('B');
    stream.onmessage({data:JSON.stringify({done:true,status:'completed',id:'B'})});
    assert.equal(state.commonJob.status,'completed');
    assert.equal(state.hostscanJob.status,'completed');
    assert.equal(rendered,0);
    """)


def test_dashboard_repeated_final_event_is_inert():
    javascript(browser_function("function streamCommonJob", "function commonScanStatusLabel") + """
    let stream, rendered=0;
    class EventSource {constructor(){stream=this} close(){}}
    const document={getElementById:()=>({style:{}})}, state={commonJob:{id:'A',status:'running'}};
    const removeCursor=()=>{}, stopElapsed=()=>{}, refreshHistory=()=>{}, loadCommonDirResults=()=>rendered++;
    streamCommonJob('A');
    const event={data:JSON.stringify({done:true,id:'A',status:'completed'})};
    stream.onmessage(event);
    stream.onmessage(event);
    assert.equal(rendered,1);
    assert.equal(state.reportJob.id,'A');
    """)
