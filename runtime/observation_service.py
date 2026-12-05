"""Bounded diagnostic metadata for an explicitly authorized Host feed."""

from collections import Counter, OrderedDict, deque
from threading import Lock


class ObservationService:
    def __init__(self, scopes, *, capacity=64, dedup_window=128):
        if not 0 < capacity <= dedup_window:
            raise ValueError("OBSERVATION_LIMIT")
        self._scopes = {actor: frozenset(works) for actor, works in scopes.items()}
        self._capacity = capacity
        self._dedup_window = dedup_window
        self._queue = deque()
        self._seen = OrderedDict()
        self._counters = Counter()
        self._lock = Lock()

    def offer(self, actor, work, event_id, operation, status):
        with self._lock:
            if (not isinstance(work, tuple) or len(work) != 3
                    or not all(isinstance(part, str) for part in work)
                    or work not in self._scopes.get(actor, ())
                    or not isinstance(event_id, str) or not 0 < len(event_id) <= 256
                    or operation != "submit" or status not in ("COMMITTED", "REJECTED")):
                self._counters["rejected"] += 1
                return False
            key = (actor, work, event_id)
            if key in self._seen:
                self._counters["duplicate"] += 1
                return False
            if len(self._queue) >= self._capacity:
                self._counters["dropped"] += 1
                return False
            self._seen[key] = None
            if len(self._seen) > self._dedup_window:
                self._seen.popitem(last=False)
            self._queue.append({"actor": actor,
                                "workRef": dict(zip(("tenantId", "authorityDomain", "objectId"), work)),
                                "eventId": event_id,
                                "operation": operation, "status": status})
            self._counters["accepted"] += 1
            return True

    def drain(self):
        with self._lock:
            events = list(self._queue)
            self._queue.clear()
            return events

    def stats(self):
        with self._lock:
            return dict(self._counters)
