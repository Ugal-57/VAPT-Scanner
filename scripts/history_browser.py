"""Run from repository root with PYTHONPATH=. and local Chromium + Playwright."""
import os
import csv
import json
import re

import subprocess
import tempfile
from pathlib import Path
from time import perf_counter

from playwright.sync_api import sync_playwright
from test_reporting import app, ingest

OUT = Path(os.environ.get("HISTORY_BROWSER_OUTPUT", "docs/history"))
OUT.mkdir(parents=True, exist_ok=True)


def fixture(index, size):
    names = ["Winter review", "Spring review", "Summer review", "Capacity test"]
    titles = ["Quarterly sign-off missing", "Incomplete retention schedule",
              "Training records pending", "Policy review overdue", "Missing review date"]
    return dict(id=f"A{index}", date=f"2026-0{1+index*2}-01", name=names[index],
                assets=["Ledger", "Catalog"], scope="Fictional administrative records",
                findings=[dict(id=f"R-{i:04}", title=titles[i % 5],
                               category=["Governance", "Training", "Retention"][i % 3],
                               severity=["Critical", "High", "Medium", "Low", "Informational"][i % 5],
                               status=["Open", "Resolved", "In progress", "Accepted risk",
                                       "Pending verification", "False positive"][(i+index) % 6],
                               owner=["Morgan", "Jordan", "Sam"][i % 3], created="2026-01-01",
                               description="Annual review evidence was incomplete.",
                               impact="Delayed approval", due="2026-10-30",
                               recommendation="Record approval and confirm the review date.")
                          for i in range(index, size+index)])


with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
    os.environ.update(HISTORY_DB=tmp+"/records.sqlite", SCANNER_API_TOKEN="fictional-token")
    app.config["ASSET_VIEW_DIR"] = tmp + "/assets"
    from asset_view import save_snapshot
    with app.app_context():
        save_snapshot(dict(id="demo", type="nuclei", domain="demo.test", status="completed",
                           result={"findings": [{"name": "<example> Ω", "severity": "low"},
                                                {"name": "password=private-marker", "severity": "HIGH"}]}))
    client = app.test_client()
    browser = pw.chromium.launch(executable_path="/usr/bin/chromium",
                                 args=["--disable-background-networking"])
    page = browser.new_page(viewport={"width": 1366, "height": 940})
    page.set_default_timeout(4500)
    page.add_init_script("sessionStorage.setItem('vapt_api_token','fictional-token')")
    errors = []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.on("dialog", lambda d: d.accept())
    fail = False

    def route(r):
        req = r.request
        path = req.url.removeprefix("http://localhost")
        if path.startswith(("/api/history", "/api/assets")):
            if fail:
                return r.fulfill(status=503)
            response = client.open(path, headers={"Authorization": req.headers.get("authorization", ""),
                                                  "Content-Type": "application/json"},
                                   method=req.method, data=req.post_data)
        elif path == "/" or path.startswith("/static/"):
            response = client.get(path)
        elif path.startswith("/api/"):
            return r.fulfill(json={})
        else:
            return r.abort()
        r.fulfill(status=response.status_code, body=response.data, content_type=response.content_type)

    page.route("**/*", route)
    page.goto("http://localhost/")
    loc = page.locator

    def capture(name, selector):
        loc(selector).evaluate("el=>el.scrollIntoView({block:'center',behavior:'instant'})")
        page.screenshot(path=OUT/(name+".png"))

    page.click("#tab-history")
    page.wait_for_selector("#reloadRecords")
    capture("empty", "#module-history")
    asset = loc(".asset-view")
    asset.locator(".av-table").first.wait_for()
    assert asset.locator(".av-cards button").count() == 6
    assert "<example> Ω" in asset.inner_text() and not asset.locator("example").count()
    asset.get_by_text("Refresh", exact=True).click()
    asset.locator(".av-table").first.wait_for()
    assert asset.locator(".av-donut").count() == 1
    for fmt in ("json", "csv"):
        with page.expect_download() as event:
            asset.get_by_text(fmt.upper(), exact=True).click()
        download = event.value
        assert download.suggested_filename == "asset-results." + fmt
        content = download.path().read_text(encoding="utf-8")
        assert "private-marker" not in content
        rows = json.loads(content) if fmt == "json" else list(csv.DictReader(content.splitlines()))
        assert {row["item"] for row in rows} == {"<example> Ω", "[redacted]"}
    assert asset.locator(".av-legend button").count() == 2
    fail = True
    page.click("#reloadRecords")
    capture("error", "#module-history [role=alert]")
    fail = False
    ingest(fixture(0, 12))
    page.click("#module-history button")
    page.wait_for_selector("#hrTable tbody")
    assert loc("#hrStats strong").first.inner_text() == "1"
    ingest(fixture(1, 24))
    last = fixture(2, 30)
    last["findings"].append(dict(id="Missing", title="<img onerror=alert(1)>"))
    last["findings"][0]["description"] = "password=neverprint /home/private fictional-token"
    ingest(last)
    page.click("#reloadRecords")
    page.wait_for_selector("#hrCharts article")
    assert loc("#hrStats strong").all_inner_texts()[:4] == ["3", "6", "67", "13"]
    assert "Unverified" in loc("#comparison").inner_text()
    assert "New 7" in loc("#comparison").inner_text()
    for width in (1920, 1366, 768, 375):
        page.set_viewport_size({"width": width, "height": 940})
        page.click("#tab-history")
        page.evaluate("scrollTo({top:0,behavior:'instant'})")
        assert loc("#module-history").evaluate("e=>e.scrollWidth<=e.clientWidth+1"), width
        page.screenshot(path=OUT/f"overview-{width}.png")
    page.set_viewport_size({"width": 1366, "height": 940})
    capture("charts", "#hrCharts")
    assert loc("#hrCharts svg").count() == 2
    assert loc("#hrCharts article").count() == 6
    for key, value, total in [("assessment", "A0", 12), ("category", "Governance", 22),
                              ("status", "Open", 11), ("owner", "Sam", 22)]:
        page.select_option(f"#hrFilters [name={key}]", value)
        assert loc("#hrStats strong").nth(2).inner_text() == str(total)
        page.click("#hrFilters button")
        page.wait_for_function("document.querySelector('.hr-ring b')?.textContent==='67'")
    page.fill("#hrFilters [name=from]", "2026-05-01")
    assert loc("#hrStats strong").nth(2).inner_text() == "31"
    page.fill("#hrFilters [name=to]", "2026-01-01")
    assert "Invalid date" in loc("#hrCount").inner_text()
    page.click("#hrFilters button")
    page.wait_for_selector("#hrTable tbody")
    capture("findings", "#hrTable")
    page.click("#nextPage")
    assert "11–20" in loc("#hrPage").inner_text()
    page.select_option("#hrSize", "25")
    page.click("#hrTable [data-key=id]")
    assert loc("#hrTable tbody tr").count() == 25
    assert loc("#hrTable tbody button").first.inner_text() == "Missing"
    page.click("#hrTable [data-key=id]")
    assert loc("#hrTable tbody button").first.inner_text() == "R-0031"
    page.click("#hrTable [data-key=id]")
    page.fill("#hrFilters [name=q]", "onerror")
    assert not loc("#hrTable img").count() and loc("#hrTable tbody tr").count() == 1
    page.fill("#hrFilters [name=q]", "no-such-text")
    assert "No matching" in loc("#hrTable").inner_text()
    page.click("#hrFilters button")
    page.select_option("#hrFilters [name=severity]", "Critical")
    assert loc("#hrStats strong").nth(2).inner_text() == "13"
    assert loc(".hr-ring b").inner_text() == "13"
    capture("tracker", "#hrTable")
    loc("#hrTable tbody button").first.press("Enter")
    capture("drawer", "#hrDetail")
    page.select_option("#hrDetail select", "Resolved")
    page.fill("#hrDetail [name=notes]", "Reviewed by committee")
    page.click("#hrDetail form button")
    page.wait_for_selector("#hrDetail", state="hidden")
    assert "Reviewed by committee" in str(client.get("/api/history", headers={
        "Authorization": "Bearer fictional-token"}).json)
    page.click("#hrFilters button")
    page.wait_for_function("document.querySelector('.hr-ring b')?.textContent==='67'")
    capture("comparison", "#comparison .hr-grid")
    page.fill("#pdfTools [name=summary]", "Basic dummysecret PIN 123456")
    page.click("#pdfTools form button")
    page.frame_locator("#pdfTools iframe").locator("h1").wait_for()
    assert "123456" not in loc("#pdfTools iframe").evaluate("e=>e.srcdoc")
    page.click("#pdfTools dialog button:first-child")
    page.fill("#pdfTools [name=summary]", "")
    page.fill("#pdfTools [name=m0]", "Northwind Foundation")
    page.fill("#pdfTools [name=m2]", "Taylor Reed")
    for kind in ["Executive summary", "Remediation", "Historical comparison", "Detailed assessment"]:
        page.select_option("#pdfTools select", kind)
        page.click("#pdfTools form button")
        frame = page.frame_locator("#pdfTools iframe")
        frame.locator("h1").wait_for()
        assert kind in frame.locator("body").inner_text()
        html = loc("#pdfTools iframe").evaluate("e=>e.srcdoc")
        assert all(x not in html for x in ["neverprint", "/home/private", "fictional-token"])
        loc("#pdfTools iframe").evaluate(
            "e=>e.contentWindow.print=()=>e.dataset.printed='yes'")
        page.click("#pdfTools dialog button:last-child")
        assert loc("#pdfTools iframe").get_attribute("data-printed") == "yes"
        sample = browser.new_page()
        sample.set_content(html)
        path = OUT/"sample.pdf" if kind == "Detailed assessment" else Path(tmp)/"sample.pdf"
        sample.pdf(path=path, prefer_css_page_size=True, print_background=True)
        content = subprocess.check_output(["pdftotext", str(path), "-"]).decode()
        assert kind in content and "Conclusion" in content and "Page 2 of" in content
        assert re.search(r"Generated \(UTC\) \d{4}-\d{2}-\d{2}", content)
        assert "neverprint" not in content
        print(kind, content.count(chr(12)), "pages")
        sample.close()
        if kind == "Detailed assessment":
            capture("preview", "#pdfTools dialog")
        page.click("#pdfTools dialog button:first-child")
    ingest(fixture(3, 10000))
    start = perf_counter()
    page.click("#reloadRecords")
    page.wait_for_selector("#hrTable tbody")
    print("10067 reload ms", round(1000*(perf_counter()-start)))
    assert loc("#hrTable tbody tr").count() == 25
    page.click("#pdfTools form button")
    assert "500 entries" in loc("#pdfTools [role=alert]").inner_text()
    page.fill("#hrFilters [name=q]", "absent fixture title")
    page.click("#pdfTools form button")
    assert "No matching assessments" in loc("#pdfTools [role=alert]").inner_text()
    print("filter ms", page.evaluate("""()=>{const start=performance.now();
        const q=document.querySelector('#hrFilters [name=q]');q.value='retention';
        q.dispatchEvent(new Event('input',{bubbles:true}));return performance.now()-start}"""))
    ingest(dict(id="UnknownDate"))
    for i in range(35):
        ingest(dict(id=f"D{i}", date=f"{1980+i}-01-01"))
    page.click("#reloadRecords")
    page.wait_for_selector("#hrCharts svg")
    assert "Undated" in loc("#hrCharts").inner_text()
    assert "Earlier dates" in loc("#hrCharts").inner_text()
    for _ in range(3):
        page.click("#tab-subdomain")
        asset.wait_for(state="hidden")
        page.click("#tab-history")
        asset.locator(".av-donut").wait_for()
        assert asset.count() == 1 and asset.locator(".av-cards button").count() == 6
    print("JS errors", errors)
    assert not errors
    browser.close()
