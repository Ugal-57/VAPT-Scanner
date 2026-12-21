# Phase 3 saved directory reports

Revision reviewed: main at 86f51c6 plus the uncommitted Phase 3 changes. The initial index and tree were clean. This work covers common and hostname directory reports. Other assessment modules retain their own formats and controls. No scan or container was started for verification.

## Review and data contract

The previous shared table rendered every row and exposed a text download. The current Sessions flow clears the active report immediately, validates job ID and type and ignores obsolete responses. A pending stop cannot publish a final report. A failed load clears controls and can be retried from Sessions. Switching reports resets local review criteria. Keyboard users can open history entries with Enter or Space. Report status and page range are announced through live regions. Focus moves to the status during loading and to the range when the active page control becomes disabled.

The parser reads FFUF JSON objects from the top-level results array. Existing incomplete-document recovery keeps complete objects. New reports preserve missing measurements as null. The private legacy parser call retains its old default values. The dashboard accepts findings arrays of plain address strings or objects with a URL, code or status, length, words, lines, content type, redirect, host and optional timestamp. Job creation and finish times are separate. It performs no inferred timestamp conversion. Missing measurements display a dash. Already stored zeros remain zero because their original provenance cannot be reconstructed. Invalid addresses that are strings remain text. Invalid row shapes are counted separately from readable rows. Invalid optional fields become unknown. A malformed envelope is unavailable. Exact duplicates and same-address observations retain storage order. Counts and export scopes refer to readable records.

The searchable view uses literal case-insensitive matching, including formatted sizes. HTTP class and byte-size filters combine before pagination. Reset filters retains search and order. Sorting is stable, numeric where appropriate and places unknowns last both ways. Timestamps sort as stored text. Original order restores storage order. Page sizes are 25, 50 (default) and 100. Changes to criteria restart at page one. The table and navigation tabs scroll inside their containers on narrow screens.

The original authenticated file endpoint and its path checks remain. Structured export rechecks the existing bearer authorization through GET /api/jobs/<id>/report-access. That endpoint returns only ID and terminal status on success, disables caching and rejects pending, missing and unrelated jobs. The browser snapshots the selected ordered scope and abandons a delayed download after a report switch. All records ignores search and filters. All matches spans pages. Current page uses just the rendered slice. UTF-8 JSON includes job, status, timestamps, scope, count and records. CSV repeats metadata per row, uses CRLF, escapes quotes and prefixes formula-like text with an apostrophe. Null becomes an empty field. Empty CSV has a header only. The filename carries job, status, scope and count.

Serialization allowlists normalized fields, drops query strings and fragments, and masks credentials and recognizable private path or secret patterns. These safeguards cannot identify arbitrary secrets embedded in free text. Original reports and the existing authenticated job API can include raw addresses and server paths. Protect both. The application uses shared bearer access, with no new user-specific ownership model. Report links require absolute HTTP(S), omit userinfo and use noopener and noreferrer. Links are never fetched automatically.

## Reconciliation

Only RM-01 had a supplied original severity. U means original severity unknown. V means RESOLVED AND VERIFIED in the saved directory scope. Test references below are functions in test_saved_results.py unless otherwise specified. Browser checks used synthetic jobs.

| ID | Severity | Before and cause | Status | Implementation | Evidence and residual limits |
|---|---|---|---|---|---|
| RM-01 | High | A late fetch replaced a newer report and download | V | saved-results.js select, app.js loadHistoryItem and exportReport | test_history_order_identity_and_failure, test_dashboard_export_race_and_denial, browser B before A. Requires matching ID and type. |
| RM-02 | U | Hardcoded eviction list omitted timeout and cancellation | V | app.py new_job, TERMINAL_STATES | test_saved_history_lifecycle_and_retention. Pending cleanup stays protected. |
| RM-03 | U | Every transition stamped finished_at | V | app.py set_job_status | test_saved_history_lifecycle_and_retention checks active jobs and repeat terminal calls. No historical rewrite. |
| RM-04 | U | Parser and host conversion invented zero | V | app.py _parse_ffuf_json_file, saved-results.js normalize | test_saved_ffuf_nulls_and_distinct_rows, test_saved_rows_links_and_duplicates. Earlier zeros are ambiguous. |
| RM-05 | U | Table assumed every object had valid scalar fields | V | normalize, app.js renderCommonFindingsTable | test_saved_rows_links_and_duplicates and browser mixed rows. Optional invalid measurements become unknown. |
| RM-06 | U | Host reports collapsed records by URL | V | app.py run_hostscan_job report collection, normalize | test_saved_ffuf_nulls_and_distinct_rows and repeated browser rendering. Old discarded rows cannot be recovered. |
| RM-07 | U | Stored values were assigned directly to href | V | saved-results.js link, app.js el | test_saved_rows_links_and_duplicates and inert HTML, unsafe URL browser check. Relative links remain text. |
| RM-08 | U | A constructed path implied file availability | V | app.py _save_text_report, _report_metadata, app.js loadCommonDirResults | test_saved_stop_pending_and_download. A file removed after retrieval can still yield 404. |
| RM-09 | U | Text output omitted collected fields | V | report_access, serialize, scope, exportReport | test_export_unicode_formula_and_redaction, test_export_scope_order_and_empty, test_export_authenticated_and_pending. Original text stays compact. |
| RM-10 | U | Only the common job mirror transitioned | V | app.js streamCommonJob and history restore | test_dashboard_stream_completion_during_history, test_dashboard_repeated_final_event_is_inert. Reopen history if disconnected. |
| RM-11 | U | Stop acknowledgement preceded result collection | V | app.py stop_job, set_job_status, stream_job, list_sessions | test_saved_stop_pending_and_download, test_dashboard_history_pending_identity_and_terminal_states. A lost worker cannot confirm completion. |
| RM-12 | U | JSONL object and nested types were assumed | V | app.py _nuclei_findings_from_jsonl | test_saved_jsonl_neighbors, test_nuclei.py JSONL tests. Type guards preserve existing grouping. |

## Persistence review

The job dictionary and session index are process local. Status, timestamps, findings, active selections and terminal lines have no durable session index. History can reopen retained completed, partial, stopped, CANCELLED, TIMED_OUT and failed directory jobs in that process. Pending jobs need finalization. MAX_JOB_RETENTION still defaults to 50. New admissions evict oldest eligible terminal entries and do not delete files.

Compose mounts data/results and data/reports on the host. Files there can survive a restart, including text and FFUF JSON, but a new process cannot enumerate them through Sessions. A known file under RESULTS_DIR may remain accessible by authenticated path. Older standalone files are not imported. New hostname report directories include job IDs to avoid same-second collisions. Existing paths remain untouched. Back up mounted files separately under restricted access. Review retention, encryption and disposal with the owner. Future work should evaluate a durable versioned index with ownership, atomic publication, restore checks and explicit expiry policy. No migration or cleanup policy was introduced.

## Verification

The supplied baseline was 254. Run pytest -q twice with the repository loopback guard. The 16 added tests use Flask test clients, temporary files and Node. Existing assertions remain intact. Check both JS files with node --check and compile app.py and test_saved_results.py with python3 -m py_compile. The standalone live hostscan script is outside the offline pytest run.

Chromium 156 with Selenium loaded the actual dashboard body, stylesheet and scripts, using synthetic responses, stub storage and intercepted downloads. The map, external fonts and real API were excluded. CSP, network blocking and resolver restrictions isolated the page. Desktop 1280 and 1920, tablet 768 and mobile 375 passed. Checks covered selection races, loading, errors, retry, download association, missing and unsafe data, long text, page controls, local review, exports, keyboard activation, focus, configuration refresh and overflow. No browser log entries were observed. This was component integration, without live end-to-end requests, screen reader testing or Windows Docker validation.

### Measured performance

Three-trial medians at 1280 px on the same Chromium installation using an isolated report card, synthetic records, original backup and revised sources. Times are milliseconds. Initial excludes forced layout. Layout is cumulative through offsetHeight. DOM counts are tbody descendants. Page, search, sort and filter include layout. Search used a1, sort descending URL, filter HTTP 2xx. JSON and CSV times measure all-record serialization only. Those controls had no old counterpart. Heap is approximate post-GC JavaScript MiB, excluding native DOM and peak allocation.

| Rows | Initial old/new | Layout old/new | DOM old/new | Next | Search | Sort | Filter | JSON | CSV | Heap old/new |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|100|3.1/2.5|13.8/10.6|1100/750|10.4|5.2|15.7|13|0.9|1.2|0.63/0.76|
|1000|25.8/2.8|152.2/10.7|11000/750|10.5|14|9.9|11.8|4.6|6|0.76/0.91|
|5000|150.2/7.6|693/15.7|55000/750|9.7|17.7|9.6|9.2|17.9|21.6|1.31/1.34|
|10000|337.5/7.4|1437.7/16|110000/750|10.8|23|12.6|13.3|36.4|50.8|1.83/1.85|
|25000|800.5/10.9|3625.4/18.9|275000/750|11|25.6|12|9.8|84.6|110.2|3.4/3.49|

Only rendered rows are bounded. Full responses, search, ordering and export buffers still scale with report size. Review larger datasets before considering server pagination. Existing layered history handlers and shared module badges remain maintenance concerns.

## Recovery

Verify the external backup with sha256sum -c SHA256SUMS in its directory. Compare the current diff with this change set and save any later owner edits separately. Restore only the five backed-up source paths if unchanged since review. Move the new saved-results.js, test_saved_results.py and this audit outside the tree only after confirming they contain no later changes. Recheck Git status, rerun offline tests and refresh cached browser assets. Leave all result files and mounts intact.
