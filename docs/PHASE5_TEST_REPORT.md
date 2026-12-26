# Phase 5 offline verification

| Run | Result |
| --- | --- |
| Baseline on 53fb357, test_reporting.py, test_asset_view.py and test_saved_results.py | 33 passed |
| Two new corruption fixtures before production changes | Both failed with HTTP 500 |
| Final run of the same three modules | 41 passed including eight new cases |
| Final run including test_privacy_log.py | 52 passed |
| Compose syntax and interpolation | docker compose config --quiet succeeded |
| Linux Docker persistence | Two containers using the installed image, network disabled, UID 1000, current reporting.py mounted read-only and a temporary history bind mount. The second container reopened the first container’s Unicode assessment. |

Run the final tests with `pytest -q test_saved_results.py test_asset_view.py test_reporting.py test_privacy_log.py`. Added cases cover malformed neighbors, legacy defaults, untrusted row keys, concurrent replacement, corrupt revisions, authentication for both asset endpoints, storage errors and a fresh Flask application's view of a committed UTC remediation revision.

## Browser evidence

Run `HISTORY_BROWSER_OUTPUT="$(mktemp -d)" PYTHONPATH=. python3 scripts/history_browser.py` with local Chromium, compatible Playwright and pdftotext. The system Playwright installation lacked its driver. The verification used an already installed Python 3.13 Playwright environment. Browser requests were intercepted and served by a Flask test client or fixture responses. The output directory and both stores were temporary.

The harness checks the empty archive, injected 503, retry, refresh after import, severity and remediation counts, date ranges, filters, pagination, HTML escaping and trend buckets. It loads 10,067 findings. Asset fixtures exercise cards, refresh, SVG charts and parsed JSON and CSV downloads containing Unicode and a synthetic credential marker.

Chromium printed executive, remediation, comparison and detailed reports to 7, 12, 9 and 24 pages respectively for these fixtures. Extracted text checks cover document identity, generation date, page numbering, conclusion and redaction. The harness also checks the 500-entry preview guard. Visual inspection of every printed page and native printer dialogs remains manual.

## Exclusions

Scanner and resolver modules test_dirscanner, test_dns_resolution, test_hostscan, test_ip_mode, test_nmap and test_nuclei, smoke scripts, and scanner binaries were outside the reporting acceptance suite. They include target-facing or scanner execution paths. No live scanner or external target was used. No tests were removed or marked skipped. Production volume contents, native Windows and operator print dialogs were excluded to preserve user data and respect host availability.
