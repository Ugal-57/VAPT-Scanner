"""Limit application log messages to approved fields."""
import json
import logging
import uuid

_EVENTS = frozenset({
    "job_error", "directory_creation_error", "job_configuration",
    "job_failure", "proxy_cleanup_error", "configuration_error",
    "authorization_rejected", "application_start", "application_stop",
    "templates_updated", "report_read_error", "asset_snapshot_failed",
})


_FRAMEWORK_EVENTS = frozenset(
    f"{source}_{kind}" for source in ("flask", "werkzeug", "cors") for kind in ("event", "error")
)


def log_event(logger, level, event, job_id=None):
    """Only pass literal event names and server-generated UUIDs to logging."""
    approved = isinstance(event, str) and (event in _EVENTS or event in _FRAMEWORK_EVENTS)
    fields = {"event": event if approved else "unknown"}
    if isinstance(job_id, str) and len(job_id) == 36:
        try:
            identifier = uuid.UUID(job_id)
        except ValueError:
            identifier = None
        if identifier and identifier.version == 4 and str(identifier) == job_id:
            fields["job_id"] = job_id
    logger.log(level, "%s", json.dumps(fields, sort_keys=True))


class _PrivateStream(logging.StreamHandler):
    """Never let logging's default error reporter dump a traceback to stderr."""

    def __init__(self, stream=None):
        super().__init__(stream)
        self.failed_writes = 0

    def handleError(self, record):
        # Handler.handle holds the handler lock. Never retry on the failing sink.
        self.failed_writes = min(self.failed_writes + 1, 2**63 - 1)


def event_logger(stream=None):
    """Own a single destination independent of root and third-party handlers."""
    output = logging.Logger("privacy.events", logging.INFO)
    output.propagate = False
    handler = _PrivateStream(stream)
    handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%dT%H:%M:%S"
    ))
    output.addHandler(handler)
    return output


class _FrameworkEvents(logging.Filter):
    def __init__(self, output, source):
        super().__init__()
        self.output = output
        self.source = source

    def filter(self, record):
        # Drop the entire original record before handlers can format its
        # URL, arguments, exception, cached traceback or arbitrary extras.
        if record.levelno >= logging.INFO:
            event = self.source + ("_error" if record.levelno >= logging.ERROR else "_event")
            log_event(self.output, record.levelno, event)
        return False


def protect_framework_logs(app, output):
    """Install at startup, before CORS initialization and the first request."""
    sources = [(app.logger, "flask"), (logging.getLogger("werkzeug"), "werkzeug")]
    for name in ("flask_cors", "flask_cors.core", "flask_cors.extension", "flask_cors.decorator"):
        sources.append((logging.getLogger(name), "cors"))
    for source, label in sources:
        for existing in source.filters:
            if isinstance(existing, _FrameworkEvents):
                existing.output = output
                break
        else:
            source.addFilter(_FrameworkEvents(output, label))
