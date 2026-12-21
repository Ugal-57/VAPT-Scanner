# Phases 3.5–3.7 | Partial privacy audit

**HOLD.** This document covers only log confidentiality and runtime artifact exclusions.
The starting checkout was clean on main at b3b34bc. Phase 3 was committed.
No dashboard, persistence, recovery, authentication, scheduling or execution changes were made.

## Initial pass (superseded by the privacy follow-up below)

Fourteen explicit application logger calls now use privacy_log.py. Previously some calls
included exception text, tracebacks, target identifiers or configuration selections.
The helper emits JSON message bodies with an approved event name and an optional
canonical UUIDv4 job identifier. Unknown names become "unknown". Existing timestamp
and severity prefixes remain, so the whole line is not JSON. Diagnostics lose exception
detail. Treat correlation IDs as private. The helper installs no handlers or buffers.
This does not cover framework access logs, subprocess output, browser events, stored
reports, uncaught exceptions or existing logs. Destination failures were not tested.

Dockerfile copies the build context. The new module must ship with app.py.
Docker exclusions now cover nested credential directories, environment files,
keys, logs, captures, temporary files and database files including SQLite sidecars.
Git exclusions now also cover common database, sidecar, capture, temporary and
rotated log filenames. Use screenshots/ and artifacts/ for local evidence.
Patterns cannot protect arbitrary filenames, tracked files, existing images or Git history.
Keep private material outside the build context. Review newly ignored source fixtures
before relying on Git status. No new storage, schema, dependencies or settings were added.

## Initial evidence and limitations

On the local Linux checkout, two consecutive runs of
`pytest -q test_privacy_log.py` each collected and passed 3 tests in 0.12 seconds
with zero failures, skips or deselections. Tests cover synthetic exception and newline
redaction, UUID preservation, handler stability, static application call arguments,
Git behavior in a temporary repository and selected Docker rule presence.
Python compilation passed for app.py, privacy_log.py and test_privacy_log.py.
No server import, real data inspection, full regression, browser checks, benchmarks,
Windows tests or Docker runtime verification was performed. The prior 270-test result
remains unverified. No milestone closure or application-wide privacy assurance is implied.

## Recovery to the original baseline

The local pre-edit backup is /tmp/privacy-20261221T113327Z-lZAJJb.
Temporary storage may expire. Preserve a private copy if needed. Run
`sha256sum -c SHA256SUMS` inside it before restoring. Compare current files and
save any later edits separately. Restore app.py, .gitignore and .dockerignore together,
then move the new helper, test and this audit outside the checkout. Review Git status
and ignored artifacts before staging anything. Restoring older rules can expose local
files to builds and restoring older logging can expose private values again.

## Privacy follow-up on 2026-12-21

The previous six uncommitted files were preserved. A local Flask fixture reproduced
default logging of a private URL path and exception message on HTTP 500.

### Logging and compatibility

Before CORS setup, the application installs filters on its Flask logger, werkzeug,
flask_cors and the core, extension and decorator loggers under flask_cors.
Each filter discards the original record before handlers format it. At INFO and
above it emits one fixed event with the original severity. Reinstalling the filters
redirects them to the selected output without adding duplicates. The last installation
controls these shared logger names within the process. Python logger filters do not
cover unnamed descendants or third-party handlers that run before these filters.

Application events and framework summaries use a dedicated stderr handler with the
existing timestamp, severity and JSON message format. Authentication and startup
messages previously printed to stdout now use this channel. Log consumers relying
on root logger propagation, HTTP status, paths, client addresses, traceback details
or the old printed strings need adjustment. Canonical UUIDv4 correlation is preserved.
Authentication decisions and response bodies in the guard were unchanged.

Write and flush failures increment logger.handlers[0].failed_writes in memory up
to the signed 64-bit maximum. There is no retry, fallback traceback, queue or disk
copy. Lost events cannot be recovered. The counter resets on process exit.
A blocked stream can still block a synchronous write. Keep debug mode disabled.
Direct server output, debugger pages, other loggers, subprocesses, proxies, existing
logs and application response contents outside the tested guard remain unaudited.

### Packaging and verification

Compose uses the repository root and Dockerfile. The application COPY includes
privacy_log.py under the reviewed rules. Nested Git metadata, Python caches and
Compose overrides are now excluded too. Temporary synthetic files exercised Git
itself and a test model limited to the root and recursive basename patterns in
.dockerignore. This evidence does not establish actual Docker image contents.
Include the untracked helper in the same commit as app.py.

Two consecutive local runs of `pytest -q test_privacy_log.py` each collected and
passed 11 tests with zero failures, skips or deselections in 0.24 s and 0.23 s.
Python compilation passed for all three Python files. Tests used Flask's in-process
client, Werkzeug's access formatter without a socket, named CORS loggers and the
isolated request guard. Synthetic values covered bearer credentials, environment
values, paths, reports, stack details, Unicode and injected newlines. Destination
tests covered missing, denied, closed and broken streams, flush failure and recovery.
Flask-CORS was unavailable in the local test interpreter. Actual extension behavior,
full application startup, the complete suite and container execution remain unverified.

### Follow-up rollback

The six pre-follow-up files and SHA256SUMS are in
`/tmp/privacy-followup-20261221T113724Z-Qq3fTX`. Verify the manifest inside that
directory and compare later edits before restoring corresponding files by relative
path. This snapshot retains the first privacy pass. The earlier backup predates it.
