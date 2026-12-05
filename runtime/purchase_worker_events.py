"""One bounded event reader for an already owned P dispatch, never a launcher.

The original absolute deadline limits waiting; it cannot be replaced by a lease.
The trusted stop callback MUST stop and wait for the original OS job, close its
output pipe, and return jobZeroActive/cleanupComplete proof. Session owns B's
terminal observation separately; this module neither submits nor grants it.
"""
from collections import deque
from datetime import datetime, timezone
import json
import re
import threading
import time

_OWNERS = {}
_OWNERS_LOCK = threading.Lock()


class PurchaseWorkerEventError(RuntimeError):
    def __init__(self, code, owner, dispatch, original_deadline, detail=None):
        self.code = code
        self.owner = owner
        self.dispatch = dispatch
        self.original_deadline = original_deadline
        self.detail = detail
        super().__init__(code + ":" + owner + ":" + dispatch)


class PurchaseWorkerEvents:
    def __init__(self, supervisor, original_dispatch, original_deadline, stop_original,
                 *, owner="purchase-owner", queue_limit=16, frame_limit=64,
                 max_frame_bytes=256 * 1024, cleanup_timeout=5):
        if (not isinstance(original_dispatch, str) or not original_dispatch or not owner
                or not callable(stop_original) or type(queue_limit) is not int
                or type(frame_limit) is not int or not 1 <= queue_limit <= frame_limit <= 4096
                or type(max_frame_bytes) is not int or not 1 <= max_frame_bytes <= 256 * 1024
                or not 0 < cleanup_timeout <= 30):
            raise ValueError("P_SDK_EVENT_READER_CONFIGURATION")
        if (not isinstance(original_deadline, str) or not original_deadline.isascii()
                or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", original_deadline)):
            raise ValueError("P_SDK_ORIGINAL_UTC_DEADLINE_REQUIRED")
        try:
            self.deadline = datetime.fromisoformat(original_deadline.replace("Z", "+00:00"))
            if self.deadline.year < 1970:
                raise ValueError("year before native UTC range")
        except ValueError:
            raise ValueError("P_SDK_ORIGINAL_UTC_DEADLINE_REQUIRED") from None
        self.original_deadline = original_deadline
        self.owner, self.dispatch = owner, original_dispatch
        self.supervisor, self.stop_original = supervisor, stop_original
        self.queue_limit, self.frame_limit = queue_limit, frame_limit
        self.max_frame_bytes, self.cleanup_timeout = max_frame_bytes, cleanup_timeout
        # A backward wall-clock movement can never extend this original budget.
        self.monotonic_deadline = time.monotonic() + max(0, (self.deadline - datetime.now(timezone.utc)).total_seconds())
        self.condition = threading.Condition()
        self.frames = deque()
        self.total_frames = 0
        self.terminal = self.timeout_error = self.cleanup_error = None
        self.closing = self.closed = False
        self.closer = None
        self.cleanup_receipt = None
        self.key = (id(supervisor), original_dispatch)
        self.thread = threading.Thread(target=self._pump, name="purchase-events-" + original_dispatch, daemon=True)
        with _OWNERS_LOCK:
            if self.key in _OWNERS:
                raise self.error("P_SDK_READER_ALREADY_OWNED")
            _OWNERS[self.key] = self
        try:
            self.thread.start()
        except BaseException:
            with _OWNERS_LOCK:
                _OWNERS.pop(self.key, None)
            raise

    def error(self, code, detail=None):
        return PurchaseWorkerEventError(code, self.owner, self.dispatch, self.original_deadline, detail)

    @property
    def reader_alive(self):
        return self.thread.is_alive()

    @property
    def buffered_frames(self):
        with self.condition:
            return len(self.frames)

    @property
    def pending_frames(self):
        """Original unread frames remain available for forensic retention."""
        with self.condition:
            return tuple(self.frames)

    def _terminal(self, code, detail=None):
        with self.condition:
            if self.terminal is None:
                self.terminal = self.error(code, detail)
            self.condition.notify_all()

    def _pump(self):
        try:
            while True:
                with self.condition:
                    if self.total_frames >= self.frame_limit:
                        self._terminal("P_SDK_EVENT_FRAME_LIMIT")
                        return
                    self.condition.wait_for(lambda: self.closing or len(self.frames) < self.queue_limit)
                    if self.closing:
                        return
                event = self.supervisor.read_event(self.dispatch)
                if event is None:
                    self._terminal("P_SDK_EVENT_EOF")
                    return
                if not isinstance(event, dict) or not isinstance(event.get("event"), str) or not event["event"]:
                    self._terminal("P_SDK_EVENT_SHAPE")
                    return
                encoded = json.dumps(event, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
                if len(encoded) > self.max_frame_bytes:
                    self._terminal("P_SDK_EVENT_FRAME_SIZE", dict(bytes=len(encoded)))
                    return
                with self.condition:
                    # Keep the exact object, including worker-error original frames.
                    self.frames.append(event)
                    self.total_frames += 1
                    self.condition.notify_all()
        except Exception as error:
            self._terminal("P_SDK_EVENT_READER_ERROR", dict(errorType=type(error).__name__, error=str(error)[:256]))
        finally:
            with self.condition:
                self.condition.notify_all()

    def read(self, original_deadline):
        if original_deadline != self.original_deadline:
            raise self.error("P_SDK_DEADLINE_CHANGED")
        with self.condition:
            while True:
                if self.closing:
                    raise self.error("P_SDK_EVENTS_CLOSED")
                if self.timeout_error is not None:
                    raise self.timeout_error
                remaining = min(self.monotonic_deadline - time.monotonic(), (self.deadline - datetime.now(timezone.utc)).total_seconds())
                if remaining <= 0:
                    self.timeout_error = self.error("P_SDK_ORIGINAL_DEADLINE", dict(originalFrames=list(self.frames)))
                    raise self.timeout_error
                if self.frames:
                    event = self.frames.popleft()
                    self.condition.notify_all()
                    return event
                if self.terminal is not None:
                    raise self.terminal
                self.condition.wait(remaining)

    def close(self):
        ident = threading.get_ident()
        with self.condition:
            if self.closed:
                return self.cleanup_receipt
            if self.closing:
                if self.cleanup_error is not None:
                    raise self.cleanup_error
                if self.closer == ident:
                    return None  # Recursive trusted callback does not claim completion.
                self.condition.wait_for(lambda: self.closed or self.cleanup_error is not None, self.cleanup_timeout)
                if self.closed:
                    return self.cleanup_receipt
                raise self.cleanup_error or self.error("P_SDK_CLEANUP_UNPROVEN")
            self.closing, self.closer = True, ident
            self.condition.notify_all()
        failure = None
        receipt = None
        try:
            receipt = self.stop_original(self.dispatch)
            if (not isinstance(receipt, dict) or receipt.get("state") not in ("EXITED", "FAILED", "STOPPED_BEFORE_START")
                    or receipt.get("activeProcesses") != 0 or receipt.get("jobZeroActive") is not True
                    or receipt.get("cleanupComplete") is not True):
                failure = self.error("P_SDK_CLEANUP_UNPROVEN")
        except Exception as error:
            failure = self.error("P_SDK_CLEANUP_UNPROVEN", dict(errorType=type(error).__name__, error=str(error)[:256]))
        self.thread.join(self.cleanup_timeout)
        with self.condition:
            if self.thread.is_alive():
                failure = self.error("P_SDK_CLEANUP_UNPROVEN", dict(readerAlive=True))
            if failure is not None:
                # Keep ownership: an unproven cleanup must never enable reader #2.
                self.cleanup_error = failure
                self.condition.notify_all()
                raise failure
            self.cleanup_receipt, self.closed = receipt, True
            self.condition.notify_all()
        with _OWNERS_LOCK:
            _OWNERS.pop(self.key, None)
        return receipt
