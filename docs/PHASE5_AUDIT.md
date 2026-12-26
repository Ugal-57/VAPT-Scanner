# Phase 5 application audit

The checkout started on main at 53fb357 with no tracked edits. The sole untracked entry was preview/. No repository AGENTS.md was found. Implementation used fix/phase5-application-stability.

## Findings and changes

| Component | Finding | Change |
| --- | --- | --- |
| Assessment archive | One malformed SQLite document aborted the entire read transaction’s response. Older documents missing optional arrays also failed in the presentation path. | reporting.py now reuses import validation and defaults on read. It counts unreadable assessments and revisions. history.js displays a partial-read warning. |
| Remediation | Orphaned or malformed latest snapshots interrupted the archive. A damaged edit cannot establish a current status. | Validate the revision before applying it, display Unverified for an unreadable latest edit and return a generic storage error for unreadable edit history. Existing transactions and revision conflict checks protect writes. |
| Asset overview | JSON parsing accepted arrays and malformed row shapes. The list and summary then assumed mappings. Unexpected row fields could enter the response. | asset_view.py validates snapshot shapes, emits only display columns and distinguishes storage access errors from missing files. It groups nonstandard severity labels consistently. |
| Concurrent saves | Writers for the same job shared a temporary filename. | Write UTF-8 JSON to a unique sibling file, flush and replace the destination. Each published snapshot is a whole document. |
| Asset refresh | Overlapping loads could publish a previous selection or allow export while a new selection loaded. | asset-view.js clears pending data, shows loading feedback and checks a request counter before rendering. SVG charts and tables are replaced together. |
| Exports | Asset downloads used an untyped Blob and lacked the saved-results field redactor. PDFs showed the assessment date without a generation date. | Reuse saved-results.js export cleaning for JSON and CSV, set MIME types and print the UTC generation date. |
| Deployment | Shell entrypoints had LF in the checkout but lacked checkout attributes. | .gitattributes pins shell scripts and Dockerfiles to LF. |

## Architecture and scope

Flask's existing bearer-token guard covers reporting routes. Phase 3 saved sessions, Phase 4 manually imported SQLite assessments and per-job asset JSON snapshots have distinct sources. Refresh queries the corresponding store. A finished job alone does not populate the assessment archive. No automatic import or migration was added.

Dashboard filters, cards, charts, comparisons and the browser print preview use the existing history.js calculations. Asset charts use native SVG and DOM text nodes. PDF production uses the operator’s browser. The application image does not need a PDF renderer.

Compose uses relative bind mounts for results, reports and history, reads .env and probes the local /health endpoint. The entrypoint prepares the history directory, changes to the scanner user and execs the service process. Linux fixture verification used the local image and disposable storage. See the test report for its scope.

## Change inventory

Production changes are in reporting.py, asset_view.py, static/js/history.js, static/js/asset-view.js, static/js/saved-results.js and .gitattributes. Verification changes are in test_reporting.py, test_asset_view.py and scripts/history_browser.py. The three PHASE5 documents record the audit, results and manual checks. Existing README instructions still apply.
