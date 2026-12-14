"""Chapter 7, Topic 62: the redacting log filter, installed when the reviewer package is imported."""

from __future__ import annotations

import logging
import threading

from reviewer.redact import current, enabled


class RedactingFilter(logging.Filter):
    """Rewrites a record's message with its values already filled in and redacted.

    A logging.Filter's filter() gets each LogRecord; returning False would drop the record.
    This one never drops anything: it only rewrites the message, then returns True.
    """
    # threading.local(): a separate "on" flag per thread, so one thread's redaction
    # does not switch the filter off for another thread.
    _busy = threading.local()

    def filter(self, record: logging.LogRecord) -> bool:
        """Redact `record`'s message in place; always True (keep the record)."""
        # Skip when this thread is already redacting (no endless recursion), when
        # redaction is off, or inside a Temporal workflow.
        if getattr(self._busy, "on", False) or not enabled() or in_workflow():
            return True  # logged while redacting (by Presidio itself), or by deterministic workflow code
        # getMessage() fills the %s placeholders from record.args. Store the finished, redacted
        # message and clear args, so no handler can format the original values again.
        self._busy.on = True
        try:
            record.msg, record.args = current().redact(record.getMessage(), "text"), ()
        finally:
            self._busy.on = False
        return True


def in_workflow() -> bool:
    """True when called from Temporal workflow code (which must stay deterministic)."""
    # Temporal is optional: without it installed, nothing can be a workflow.
    try:
        from temporalio import workflow
    except ImportError:
        return False
    return workflow.in_workflow()


def install_log_filter() -> None:
    """Run the filter as each record is created. A filter added to a logger is
    skipped for records that propagate up from child loggers, so this is the
    one place that sees every record from every library."""
    # The record factory is the function logging calls to build every LogRecord.
    # Already wrapped (installed twice)? Then do nothing.
    original = logging.getLogRecordFactory()
    if getattr(original, "redacting", False):
        return
    log_filter = RedactingFilter()

    # The new factory builds the record as before, then redacts it straight away.
    def factory(*args, **kwargs):
        """Build a LogRecord with the original factory, then redact it."""
        record = original(*args, **kwargs)
        log_filter.filter(record)
        return record

    # Functions can carry attributes: this one marks the factory as ours.
    factory.redacting = True
    logging.setLogRecordFactory(factory)
