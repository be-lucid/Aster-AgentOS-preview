"""Private V40 reference scheduler. Work keys affect order, never authority."""
from collections import deque
import json,time

from host_queue import HostQueue as LegacyQueue, classify as legacy_classify


CAPACITIES = {"control": 32, "disposition": 64, "normal": 32}
TURN = ("control",) * 4 + ("disposition",) * 4 + ("normal",) * 2
STANDING_CAPACITIES = dict(CAPACITIES, trigger=16)
STANDING_TURN = ("control", "disposition", "normal", "trigger")


def classify(role, method, args, *, standing=False):
    if method in {'psp-query-submit','psp-meter-submit','psp-original','psp-close-expired-original'}:
        return 'disposition'
    command = args.get("command", {}) if method == "submit" else {}
    kind = command.get("payloadType")
    operation = command.get("payload", {}).get("operation")
    if kind == "ReceiveWaitDispatch":
        return "disposition"
    if standing and kind in {"ExpireWait","CloseWork","ReturnAllocation"}:
        return "disposition"
    if standing and command.get("extensionId") == "v40-standing-1":
        return {"AdoptStandingObservation": "disposition", "StopStandingMandate": "control",
                "PublishStandingMandate": "control", "ScanStandingMandate": "trigger",
                "RecordTriggerCandidate": "trigger", "AdmitTriggeredWork": "trigger"}.get(
                    kind, "normal")
    if standing and (kind == "RiskReview" and operation == "WithdrawOutcome"
            or kind == "PurchaseS2" and operation == "InvalidateVerification"
            or kind in {"AdoptRevocation", "SetDomainMode"}):
        return "control"
    if standing and (kind in {"BindRecovery", "RebindPreparedRecovery", "QueryOriginal", "ReclaimHumanWorkLease"}
            or method in {"reference-purchase-cuts", "reference-ack-purchase-cut"}):
        return "disposition"
    if standing and kind == "AdmitAttempt" and command.get("payload", {}).get("purpose") == "QUERY":
        return "disposition"
    if role == "risk-coordinator" and (method == "risk-wait-scan-head"
            or command.get("extensionId") == "risk-s1-1" and operation == "Scan"):
        return "disposition"
    if role == "operator" and command.get("extensionId") == "context-s3-1":
        if operation == "Revoke":
            return "control"
        if operation == "ConfirmCut":
            return "disposition"
    if role == "operator" and command.get("extensionId") == "inference-s4-1" and operation in {"ObserveResult", "ObserveBill"}:
        return "disposition"
    if role == "operator" and command.get("payloadType") in {"QueryOriginal", "RebindPreparedRecovery"}:
        return "disposition"
    return legacy_classify(role, method, args)


def work_key(data):
    try:
        args = json.loads(data).get("args", {})
        command = args.get("command", {})
        expected = command.get("expectedVersions", {})
        ref = expected.get("work", {}).get("ref") or command.get("payload", {}).get("workRef")
        if not ref and command.get("extensionId") in {"context-s3-1", "inference-s4-1", "purchase-s2-1", "risk-s1-1", "v40-standing-1"}:
            ref = command.get("targetRef")
        key = ref.get("objectId") if isinstance(ref, dict) else args.get("work")
        return key if isinstance(key, str) and len(key) <= 256 else ""
    except (AttributeError, ValueError, RecursionError):
        return ""


class WorkLane:
    def __init__(self):
        self.work = {}
        self.ring = deque()
        self.size = 0

    def __len__(self):
        return self.size

    def append(self, item):
        key = work_key(item[0])
        if key not in self.work:
            self.work[key] = deque()
            self.ring.append(key)
        self.work[key].append(item)
        self.size += 1

    def popleft(self):
        key = self.ring.popleft()
        queue = self.work[key]
        item = queue.popleft()
        self.size -= 1
        if queue:
            self.ring.append(key)
        else:
            del self.work[key]
        return item

    def remove_future(self,future):
        for key,queue in tuple(self.work.items()):
            item=next((item for item in queue if item[1] is future),None)
            if item is None:continue
            queue.remove(item);self.size-=1
            if not queue:
                del self.work[key];self.ring.remove(key)
            return True
        return False


class HostQueue(LegacyQueue):
    LANE_LIMITS = STANDING_CAPACITIES

    def __init__(self, exchange, *, standing=False):
        capacities = STANDING_CAPACITIES if standing else CAPACITIES
        self._turn = STANDING_TURN if standing else TURN
        super().__init__(exchange, capacities)
        with self._condition:
            self._pending = {lane: WorkLane() for lane in capacities}

    def submit(self, data, lane):
        if len(data) > 64 * 1024:
            raise ValueError("FRAME_LIMIT")
        return super().submit(data, lane)

    def admit(self,data,lane,*,timeout=2):
        """Wait for bounded local capacity, then enqueue this frame once.

        This has no transport retry. Closing/broken admission fails before
        enqueue; an accepted frame retains the usual unknown-result rules.
        """
        if lane not in self._pending:raise ValueError('QUEUE_LANE')
        if len(data)>64*1024:raise ValueError('FRAME_LIMIT')
        deadline=None if timeout is None else time.monotonic()+max(0,timeout)
        with self._condition:
            available=self._condition.wait_for(lambda:self._closing or self._broken
                or len(self._pending[lane])<self._capacity[lane],None if deadline is None else max(0,deadline-time.monotonic()))
            if not available or deadline is not None and time.monotonic()>=deadline:raise RuntimeError('HOST_QUEUE_NOT_ADMITTED:'+lane)
            return self.submit(data,lane)

    def _next(self):
        for _ in self._turn:
            lane = self._turn[self._cursor]
            self._cursor = (self._cursor + 1) % len(self._turn)
            if self._pending[lane]:
                selected=lane,self._pending[lane].popleft()
                self._condition.notify_all()
                return selected
        return None
