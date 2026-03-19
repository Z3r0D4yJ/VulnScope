"""
Scan Logger — thread-safe SSE event bus
────────────────────────────────────────
Each scan gets a unique scan_id. Callers emit structured log events;
the SSE endpoint streams them to the browser as they happen.

Usage (inside a scanner):
    from app.scanner.scan_logger import ScanLogger
    logger = ScanLogger.get(scan_id)
    logger.info("forced_browsing", "Probing /admin …")
    logger.found("forced_browsing", "HTTP 200 on /admin — possible exposure", risk="high")
    logger.done("forced_browsing")
"""

import json
import queue
import threading
import time
import uuid
from typing import Optional


class ScanLogger:
    # Registry: scan_id → ScanLogger instance
    _registry: dict[str, "ScanLogger"] = {}
    _lock = threading.Lock()

    # How long to keep a finished logger in memory (seconds)
    TTL = 300

    def __init__(self, scan_id: str):
        self.scan_id  = scan_id
        self.q: queue.Queue = queue.Queue()
        self._done    = False
        self._created = time.time()

    # ── Factory ──────────────────────────────────────────────────
    @classmethod
    def create(cls) -> "ScanLogger":
        scan_id = str(uuid.uuid4())
        inst = cls(scan_id)
        with cls._lock:
            cls._registry[scan_id] = inst
            cls._evict_old()
        return inst

    @classmethod
    def get(cls, scan_id: str) -> Optional["ScanLogger"]:
        return cls._registry.get(scan_id)

    @classmethod
    def _evict_old(cls):
        now = time.time()
        stale = [sid for sid, lg in cls._registry.items()
                 if lg._done and now - lg._created > cls.TTL]
        for sid in stale:
            del cls._registry[sid]

    # ── Emit helpers ─────────────────────────────────────────────
    def _emit(self, level: str, check: str, message: str, **extra):
        event = {
            "ts":      round(time.time() * 1000),
            "level":   level,   # info | found | warn | error | done | header
            "check":   check,
            "message": message,
            **extra,
        }
        self.q.put(event)

    def header(self, message: str):
        """Section separator / module start."""
        self._emit("header", "", message)

    def info(self, check: str, message: str):
        self._emit("info", check, message)

    def found(self, check: str, message: str, risk: str = "info"):
        self._emit("found", check, message, risk=risk)

    def warn(self, check: str, message: str):
        self._emit("warn", check, message)

    def error(self, check: str, message: str):
        self._emit("error", check, message)

    def done(self, check: str, message: str = ""):
        self._emit("done", check, message or f"{check} voltooid")

    def finish(self):
        """Signal end of scan — closes the SSE stream."""
        self._emit("finish", "", "Scan voltooid")
        self._done = True

    # ── SSE generator ────────────────────────────────────────────
    def sse_stream(self):
        """
        Generator that yields SSE-formatted strings.
        Blocks until events arrive or the scan finishes.
        """
        while True:
            try:
                event = self.q.get(timeout=1.0)
            except queue.Empty:
                # Keep-alive ping so the connection doesn't time out
                yield ": ping\n\n"
                if self._done and self.q.empty():
                    break
                continue

            yield f"data: {json.dumps(event)}\n\n"

            if event["level"] == "finish":
                break
