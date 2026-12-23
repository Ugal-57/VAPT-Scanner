# Results & Findings

The tab reads manually documented assessments. Nothing imports scanner results. Existing per-module results and Sessions remain available. The application uses the existing shared bearer token for reading and editing. Everyone with that token can edit. The change log records time and metadata, without individual attribution.

## Local import

Run `python3 reporting.py < assessment.json` in the application environment, once per assessment. Import only approved, credential-free records. The following example is fictional.

```json
{
  "id": "review-2026-01",
  "name": "January review",
  "date": "2026-01-20",
  "scope": "Training documentation",
  "assets": ["Learning register"],
  "findings": [{
    "id": "DOC-01",
    "title": "Approval pending",
    "category": "Training",
    "severity": "Medium",
    "description": "The register lacks an approval date.",
    "impact": "Delayed reporting",
    "recommendation": "Document the approval date.",
    "created": "2026-01-20",
    "updated": "2026-01-21",
    "due": "2026-02-10",
    "status": "Open",
    "owner": "Jordan",
    "notes": "",
    "verification": ""
  }]
}
```

IDs use up to 64 ASCII letters, digits, underscores or hyphens. Each assessment ID is unique. Reuse a finding ID across assessments only for the same issue. Dates use YYYY-MM-DD. Fields other than IDs may be omitted. Severity accepts Critical, High, Medium, Low, Informational and Unknown. Editable statuses are Open, In progress, Pending verification, Resolved, Accepted risk and False positive. Missing status displays as Unverified. Names, owners, titles, categories and individual asset labels have a 120-character limit. Other text fields allow 4,000 characters.

SQLite stores immutable source JSON and separate append-only remediation revisions in `data/history/store.sqlite`. Compose mounts that directory separately. Set `HISTORY_DB` to the same private file for both processes when overriding. Back up using the SQLite backup API. There is no automated retention. The dashboard loads one snapshot. Imports and edits roll back above a 32 MB budget calculated from serialized sources and the largest edit per observation. Older revisions still consume disk. The drawer loads up to 100 recent revisions.

## Reading the dashboard

- Totals count observations, including repeated IDs across assessments. Asset totals include all documented assets in each matching assessment. Open counts only Open. Resolved share uses all observations as denominator.
- Risk trends count Critical and High observations on each documented date. Lines connect dates in sequence. Long series aggregate earlier dates separately. Category bars group categories beyond the first 31.
- Comparison always uses two complete assessments with their latest metadata. Missing current evidence, undated reports and missing status are unverified. Resolution requires an explicit transition from Open, In progress or Pending verification to Resolved. Persistent covers other matched observations. Progress changes use percentage points.
- Select an ID to edit. On a revision conflict, copy pending edits before refreshing. The application stores the preferred page size locally.
- Preview reports of up to 500 entries and use **Print / Save as PDF** in Chromium. Choose A4 and disable browser headers and footers. The screen preview is continuous. Print preview shows pagination. Executive and comparison reports omit detailed narratives. Review all output before distribution. The export masks the active session token, path-like strings and common credential patterns. Arbitrary unlabelled secrets and text inside logos cannot be reliably identified.

## Offline verification

Run `pytest -q test_reporting.py` and `PYTHONPATH=. python3 scripts/history_browser.py` with matching local Playwright bindings and driver, Chromium and pdftotext. The latter regenerates evidence in this folder. The browser harness intercepts requests with Flask's test client and blocks external assets. It uses a temporary database. It checks the print handler with a stub and prints the preview HTML through Chromium's PDF API. Native OS dialogs and Docker startup were not exercised.

On this workstation the final measured run loaded 10,067 synthetic observations in 309 ms from clicking Refresh until table visibility. A synchronous search for retention took 17.3 ms including UI updates before paint. The table rendered 25 rows. These are single-run timings without physical network latency.

[Desktop](overview-1920.png) · [Laptop](overview-1366.png) · [Tablet](overview-768.png) · [Mobile](overview-375.png) · [Charts](charts.png) · [Findings](findings.png) · [Drawer](drawer.png) · [Tracker](tracker.png) · [Comparison](comparison.png) · [Preview](preview.png) · [Empty](empty.png) · [Error](error.png) · [Sample PDF](sample.pdf)
