# Phase 2B final configuration audit

## Decision

**READY WITH DOCUMENTED LIMITATIONS** for the reviewed administrative controls.
All four AUD defects have regression evidence. CFG-03 still has a scope
limitation. CFG-09 and CFG-12 remain open for design review. No limitation
has been marked accepted on behalf of the owner.

The starting checkout was clean on `main` at `9fb9ea9`. The review covers
Phase 2A (`eec8378`) through committed Phase 2B.7A and the uncommitted
2B.7B–G changes. It covers configuration APIs, authorization at selection,
the dashboard components and local import. Scanner execution, discovery,
deployed Docker volumes and running jobs were outside this verification.

## Original findings

The recovered descriptions supplied for this review did not include original
CFG severity ratings. Each CFG severity is therefore unknown. The separate
AUD severity ratings below are known. Source and test references use the
current checkout. JS means `static/js/app.js`, importer means
`scripts/import_seclists.py`, D means `test_dirscanner.py` and N means
`test_nuclei.py`. Entries marked local refer to uncommitted corrections.

| ID and original concern | Status | Production evidence and history | Test evidence | Remaining scope and disposition |
|---|---|---|---|---|
| CFG-01 Reimport overwrites disablement | RESOLVED AND VERIFIED | Importer `run`, `load_manifest`, `scripts/config_json.py`, `f8d34e0` + local | D `test_seclists_importer_preserves_policy_on_refresh`, `test_registry_ambiguous_json_rejected_before_writes` | New profiles still use the existing default. Preserve explicit Boolean decisions and reject ambiguity. |
| CFG-02 Overloaded status meanings | RESOLVED AND VERIFIED | `app.py` `public_wordlist_profile`, JS `wordlistStatus`, README, `cfc989f` | D `test_dashboard_declared_installation_and_validation_are_independent` | Installed means validated availability, independent of permission. Keep the documented contract. |
| CFG-03 Readiness omits constraints | PARTIALLY RESOLVED | JS `renderCommonWordlistProfiles`, `app.py` `resolve_wordlist_profiles` and `merge_wordlist_profiles`, `cfc989f` + local | D `test_dashboard_renderer_with_local_dom_stub`, `test_combined_wordlist_size_limit_is_checked_before_content_validation`, `test_merged_wordlist_size_limit_is_enforced` | Individual readiness now explains its scope. Selection totals and deduplicated output limits are enforced separately. Defer combined preflight to separate review. |
| CFG-04 Temporary failures cached | RESOLVED AND VERIFIED | `app.py` `_dashboard_content_valid` and `_wordlist_dashboard_status`, `71818ed` | D `test_dashboard_retries_transient_read_failure`, `test_dashboard_cache_metadata_and_policy`, `test_dashboard_cache_evicts_oldest_verdict` | Retry on the next listing. A positive hit relies on unchanged file identity. Retain independent validation. |
| CFG-05 Inconsistent configuration errors | RESOLVED AND VERIFIED | `app.py` `_configuration_error`, `_template_endpoint`, JS `showWordlistError`, `7ee7ba5` + local | D `test_dashboard_registry_errors_and_recovery`, N `test_configuration_catalog_exception_redaction` and `test_administrative_request_contract` | Preserve endpoint-specific HTTP codes and legacy error strings in JSON. The wordlist category header is specific to wordlists. |
| CFG-06 Initial load only | RESOLVED AND VERIFIED | JS `loadCommonWordlistProfiles`, `templates/index.html`, `dc84a9c` | D `test_dashboard_manual_refresh_preserves_selection`, `test_dashboard_error_rendering_and_refresh` plus Chromium | Manual refresh and retry preserve eligible selections in the current session. No polling. |
| CFG-07 Approval differs from authorization | RESOLVED AND VERIFIED | `app.py` `_nuclei_policy`, `select_nuclei_templates`, JS `customApprovalState`, `6a5d8e3` and `9fb9ea9` | N `test_approval_catalog_policy`, `test_approval_freshness_without_dashboard`, `test_approval_freshness_across_processes` | Rechecked at selection. The visible snapshot changes on refresh. In-flight revocation is outside scope. |
| CFG-08 Exact error text determines availability | RESOLVED AND VERIFIED | `app.py` `_WordlistError`, `_profile_error_code`, `_wordlist_dashboard_status`, local | D `test_dashboard_error_category_independent_of_message` uses one diagnostic with three distinct codes | Keep the code separate from wording. Unknown failures default to invalid. |
| CFG-09 Overlapping content validation | UNRESOLVED | Importer `inspect_wordlist` and `app.py` `_validate_wordlist_content`, present by `cb12019` | D `test_wordlist_integrity_hash_is_verified`, `test_wordlist_declared_entry_count_is_verified`, importer regressions | Both check text, hash and count at different trust boundaries. Consider sharing a low-level reader separately. Keep both independent checks. |
| CFG-10 Static remaining count | RESOLVED AND VERIFIED | `templates/index.html` built-in examples, local | D `test_dashboard_builtin_examples_have_no_fixed_remainder` | Examples are illustrative. The profile row carries the registry count. Keep the hardcoded remainder removed. |
| CFG-11 Legacy truthiness | RESOLVED AND VERIFIED | JS `wordlistStatus`, `cfc989f` + local assertions | D `test_dashboard_renderer_with_local_dom_stub` and legacy refresh case | Only Boolean flags are accepted. Legacy installed profiles remain unverified and excluded from ready totals. |
| CFG-12 One bad record blocks all profiles | UNRESOLVED | `app.py` `_load_wordlist_manifest` and `list_wordlist_profiles`, present at `eec8378` | D `test_dashboard_one_invalid_record_blocks_listing` confirms HTTP 500 and denied resolution | Preserve fail-closed behavior. Partial listing needs an explicit API and policy design for ambiguous records. |

## Administrative audit corrections

| Finding | Severity | Status | Root cause, correction and regression |
|---|---|---|---|
| AUD-01 | High | RESOLVED AND VERIFIED | Process-local inventory could outlive revocation. `9fb9ea9` refreshes custom policy and content for custom selections. N freshness tests include a spawned process and no intervening catalog request. |
| AUD-02 | High | RESOLVED AND VERIFIED | Default JSON decoding retained only the last key. Local `unique_fields` rejects duplicate decoded names in every object before policy evaluation. Seven raw cases originally failed. All nine registry cases now preserve bytes and avoid destination creation on rejection. |
| AUD-03 | Medium | RESOLVED AND VERIFIED | Internal rows, evidence, paths, arbitrary metadata and command output were serialized. Explicit public projections and controlled exceptions replace those responses. N `test_configuration_public_catalog_preview_and_upload`, `test_configuration_public_status_and_validation`, `test_configuration_update_failure_does_not_echo_diagnostics` and D `test_dashboard_private_metadata_and_path_labels` exercise synthetic markers. |
| AUD-04 | Medium | RESOLVED AND VERIFIED | Action handlers assumed object bodies and coerced IDs. Authentication now precedes strict parsing of JSON objects with unique fields. N `test_administrative_request_rejected`, `test_administrative_request_contract`, `test_administrative_request_write_failure` verify rejection before mutation or preservation on failed replacement. |

The initial administrative request group produced 25 failures and six passes.
The first three disclosure tests failed before the correction. An additional
rejected-upload test reproduced removal of the previous file. Template uploads
and approval writes now stage data beside the destination, close it, and use
atomic replacement. Only a validated upload is published. Rejection and
simulated write failure tests check the original bytes and temporary cleanup.
Atomic replacement does not serialize concurrent administrators' read/modify/write
cycles. Coordinate administrative writers until a separate concurrency design
is reviewed.

## Contracts and operational limits

- Registry version 1 uses an integer version, unique IDs and Boolean enablement.
  Duplicate names include equivalent JSON escapes and duplicates with identical
  values. An unrelated legacy importer record may omit enablement. The application
  still requires complete profile metadata.
- Refresh clears stale rows, retains eligible selections by ID, ignores older
  replies and offers retry. Configuration errors use a public error string.
  Wordlist APIs also provide `X-Configuration-Error`. A missing registry is
  different from a valid empty list.
- Administrative action and validation bodies contain only a nonempty string
  `id`. The action comes from the route. Existing authentication precedes
  parsing. Malformed bodies return 400, unsupported nonempty media 415,
  unknown resources 404 and unauthorized requests 401. A server-side failure
  can still return 500. Update accepts an empty body or empty JSON object.
- The template catalog and upload retain IDs, names, source, integrity and
  policy fields. Unsafe reasons are generalized. Preview retains selected,
  skipped and budget-excluded summaries plus counts and budget. It omits paths,
  raw evidence, arbitrary metadata and free-form reasons. Status uses a logical
  binary name and normalized version. Validator output is a controlled summary.
  External clients consuming removed fields need to migrate. Public label fields
  are for public text only. Path-like, overlong or credential-like labels may
  be suppressed. Never use public labels as secret storage.
- Existing official inventory caching remains separate from custom authorization.
  The dashboard LRU stores Boolean verdicts with identity and integrity keys,
  never content. In one synthetic 350,000-byte, 50,000-entry Flask client run,
  the first request took 79.379 ms and the median of 20 warm requests was
  1.425 ms. Peak traced Python allocations were 490,680 bytes. One validation,
  20 hits, one retained entry. Independent resolution performed another check.
  These timings do not estimate production capacity. The 129-key eviction
  test confirms the 128-entry bound. Two 32-request batches verified stable
  reads before and after a policy change, without racing simultaneous writes.

## Verification record

Use the repository root with local test dependencies. Counts below are
independent runs. The focused groups overlap the complete suite.

| Command | Collected | Passed | Failed | Skipped | Deselected |
|---|---:|---:|---:|---:|---:|
| `pytest -q test_dns_resolution.py::test_resolution_diagnostic_reports_literal_ip_without_dns` | 1 | 1 | 0 | 0 | 0 |
| `pytest -q test_dns_resolution.py` | 9 | 9 | 0 | 0 | 0 |
| `pytest -q test_dirscanner.py -k 'wordlist or dashboard or seclists or registry'` | 105 | 65 | 0 | 0 | 40 |
| `pytest -q test_nuclei.py -k 'approval or administrative or configuration or dangerous_policy'` | 119 | 69 | 0 | 0 | 50 |
| `pytest -q` first run | 254 | 254 | 0 | 0 | 0 |
| `pytest -q` second run | 254 | 254 | 0 | 0 | 0 |

The 203-test baseline gained 51 collected cases. The diagnostic now blocks DNS,
mocks both connections and asserts the original IP classification. The optional
Flask-CORS fallback works for standalone collection. The pytest fixture guards
Python address lookups and TCP connections during tests. It is not an OS firewall
for arbitrary subprocesses. External operations in the tested paths were mocked.
Local loopback sockets are required for HTTP, TLS and ChromeDriver.

Additional verification commands, with successful exits:

```sh
pytest --collect-only -q
node --check static/js/app.js
python3 -m py_compile app.py scripts/config_json.py scripts/import_seclists.py conftest.py test_dirscanner.py test_dns_resolution.py test_nuclei.py
python3 scripts/import_seclists.py --help
git diff --check
git diff --check eec8378
git diff --stat
git status --short
```

Local audit artifacts are temporary and outside Git. Commands for this checkout:

```sh
PYTHONPATH=. python3 -B /tmp/phase-2b-final.nu74Kp/performance.py
python3 /tmp/phase-2b-final.nu74Kp/wordlists.py
python3 /tmp/phase-2b-final.nu74Kp/approval.py
```

Selenium and Chromium component fixtures used synthetic fetch responses, blocked
HTTP/HTTPS and restrictive CSP. Both 1280px and 375px passed. Checks covered
labels, disabled controls, manual refresh, Tab, Enter, Space, visible focus,
focus restoration, live-region markup, selection preservation, retry, stale
responses, revocation, duplicate rows, safe text, scroll and unrelated fixture
state. Both components reported zero console entries at both widths. No horizontal
overflow was observed. Screenshots are alongside the harnesses. Full application
navigation, assistive-technology speech, Windows Docker Desktop and deployed
Kali containers were not verified. Retain those as release checks.
