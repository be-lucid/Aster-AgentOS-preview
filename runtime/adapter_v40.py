"""Bounded v40-adapter/1 framing shared by the two hosted Python adapters."""
import hashlib
import re
from collections import OrderedDict, deque
from pathlib import Path
from threading import Condition

from agentos_contracts import canonical, parse_strict

VERSION = "v40-adapter/1"
LIMIT = 65_536
QUEUE_LIMIT = 16
OPERATIONS = frozenset({"Project", "Propose", "QueryOriginal", "Reconcile", "ContributeCandidate", "OriginalDisposition"})


class Session:
    def __init__(self, epoch):
        self.epoch = epoch
        self.pending = None
        self.responding = False
        self.calls = {}
        self.controls = deque(maxlen=QUEUE_LIMIT)
        self.diagnostics = deque(maxlen=128)
        self.events = OrderedDict()
        self.sequence = 0
        self.dropped = {"count": 0, "first": None, "last": None}
        self.gaps = 0
        self.stopping = False

    def admit(self, row):
        call, operation, _ = request(row, self.epoch)
        if self.stopping or self.pending is not None:
            raise ValueError("ADAPTER_REQUEST_PENDING")
        if operation not in OPERATIONS:
            raise ValueError("ADAPTER_OPERATION_UNSUPPORTED")
        fingerprint = hashlib.sha256(canonical(row)).digest()
        previous = self.calls.get(call)
        if previous is not None and previous != fingerprint:
            raise ValueError("ADAPTER_REQUEST_FINGERPRINT_MISMATCH")
        if previous is None and len(self.calls) >= 128:
            raise ValueError("ADAPTER_REQUEST_LIMIT")
        self.calls[call] = fingerprint
        self.pending = call
        self.responding = False
        # The broker queries the original under current authority. Caching only
        # the fingerprint prevents a replay from leaking revoked content.
        return previous is not None

    def complete(self, call):
        if self.stopping or self.pending is None or call != self.pending:
            raise ValueError("ADAPTER_RESPONSE_IDENTITY")
        self.pending = None
        self.responding = False

    def control(self, control_id):
        if control_id in self.controls:
            return True
        if len(self.controls) == self.controls.maxlen:
            self.stopping = True
            return False
        self.controls.append(control_id)
        return True

    def observe(self, row):
        exact(row, "type protocolVersion channelEpoch eventId sequence category evidenceRef")
        seq = row["sequence"]
        if (row["type"] != "EVENT" or row["protocolVersion"] != VERSION or row["channelEpoch"] != self.epoch
                or not valid_id(row["eventId"]) or not valid_id(row["evidenceRef"])
                or not isinstance(seq, str) or re.fullmatch(r"0|[1-9][0-9]{0,17}", seq) is None
                or row["category"] not in ("DIAGNOSTIC", "PROGRESS", "EXIT_OBSERVED")):
            raise ValueError("ADAPTER_EVENT_IDENTITY")
        fingerprint = hashlib.sha256(canonical(row)).digest()
        previous = self.events.get(row["eventId"])
        if previous is not None:
            if previous != fingerprint:
                raise ValueError("ADAPTER_EVENT_FINGERPRINT_MISMATCH")
            return False
        ordinal = int(seq)
        if ordinal < self.sequence:
            raise ValueError("ADAPTER_EVENT_SEQUENCE")
        self.gaps += ordinal - self.sequence
        self.sequence = ordinal + 1
        self.events[row["eventId"]] = fingerprint
        if len(self.events) > 128:
            self.events.popitem(last=False)
        if row["category"] == "DIAGNOSTIC":
            if len(self.diagnostics) == self.diagnostics.maxlen:
                dropped = self.diagnostics[0]["sequence"]
                self.dropped["count"] += 1
                if self.dropped["first"] is None:
                    self.dropped["first"] = dropped
                self.dropped["last"] = dropped
            self.diagnostics.append(row)
        return True


class Ingress:
    """Receive bounded frames even while the broker is processing a request."""

    def __init__(self, session):
        self.session = session
        self.ready = Condition()
        self.frames = deque()
        self.closed = False
        self.error = None
        self.peak = 0

    def receive(self, row):
        with self.ready:
            if self.session.stopping:
                return
            if row.get("type") == "EVENT":
                self.session.observe(row)
                return
            if row.get("type") == "REQUEST" and self.session.pending is not None and not self.session.responding:
                raise ValueError("ADAPTER_REQUEST_PENDING")
            if len(self.frames) == QUEUE_LIMIT:
                raise ValueError("CAPACITY_UNAVAILABLE")
            self.frames.append(row)
            self.peak = max(self.peak, len(self.frames))
            self.ready.notify()

    def finish(self, error=None):
        with self.ready:
            self.closed = True
            self.error = self.error or error
            self.ready.notify_all()

    def take(self):
        with self.ready:
            self.ready.wait_for(lambda: self.closed or self.frames)
            if self.error is not None:
                raise self.error
            if self.session.stopping or not self.frames:
                return None
            row = self.frames.popleft()
            if row.get("type") == "REQUEST" and any(
                    later.get("type") == "REQUEST" for later in self.frames):
                raise ValueError("ADAPTER_REQUEST_PENDING")
            return row


def frame(stream):
    raw = stream.readline(LIMIT + 2)
    if not raw:
        raise EOFError("ADAPTER_EOF")
    if len(raw) > LIMIT + 1 or not raw.endswith(b"\n"):
        raise ValueError("ADAPTER_FRAME_LIMIT")
    raw = raw[:-1]
    if len(raw) > LIMIT or raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("ADAPTER_FRAME_LIMIT_OR_ENCODING")
    value = parse_strict(raw)
    if not isinstance(value, dict):
        raise ValueError("ADAPTER_FRAME_SHAPE")
    return value


def packet(value):
    data = canonical(value)
    if len(data) > LIMIT:
        raise ValueError("ADAPTER_FRAME_LIMIT")
    return data + b"\n"


def exact(row, keys):
    if set(row) != set(keys.split()):
        raise ValueError("ADAPTER_FRAME_FIELDS")


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", value) is not None


def adapter_digest(directory):
    files = sorted(Path(directory).glob("*.py"))
    return hashlib.sha256(canonical({p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files})).hexdigest()


def hello(row, profile, digest):
    exact(row, "type versions adapterDigest profileRef optionalFeatures")
    for entries in (row["versions"], row["optionalFeatures"]):
        if (not isinstance(entries, list) or len(entries) > 16
                or any(not isinstance(x,str) or not x.isascii() or len(x)>128 for x in entries)
                or entries != sorted(set(entries))):
            raise ValueError("ADAPTER_VERSION_VECTOR")
    if (row["type"] != "HELLO" or VERSION not in row["versions"]
            or row["adapterDigest"] != digest or row["profileRef"] != profile):
        raise ValueError("ADAPTER_HELLO_MISMATCH")


def request(row, epoch):
    exact(row, "type protocolVersion channelEpoch callId operation request")
    if (row["type"] != "REQUEST" or row["protocolVersion"] != VERSION or row["channelEpoch"] != epoch
            or not valid_id(row["callId"]) or not isinstance(row["operation"], str)
            or not isinstance(row["request"],dict)):
        raise ValueError("ADAPTER_REQUEST_IDENTITY")
    return row["callId"], row["operation"], row["request"]


def reference(value):
    return (isinstance(value,dict) and set(value)=={"tenantId","authorityDomain","objectId"}
            and all(valid_id(value[key]) for key in value))


def proposal(body, binding):
    exact(body,"proposalId goalRef goalRevision stepRef operationContractRef parameters evidenceRefs" +
          (" originalOccurrenceRef" if "originalOccurrenceRef" in body else "") +
          (" expectedOccurrenceHeadRevision" if "expectedOccurrenceHeadRevision" in body else ""))
    refs = [body[key] for key in ("goalRef","stepRef","operationContractRef")]
    if "originalOccurrenceRef" in body:
        refs.append(body["originalOccurrenceRef"])
    evidence=body["evidenceRefs"]
    if not isinstance(evidence,list) or len(evidence)>128:
        raise ValueError("ADAPTER_PROPOSAL_FIELDS")
    if (not valid_id(body["proposalId"]) or not isinstance(body["parameters"],dict)
            or not all(reference(ref) and ref["tenantId"]==binding["tenantId"]
                       and ref["authorityDomain"]==binding["authorityDomain"] for ref in refs+evidence)
            or body["goalRef"]!=body["stepRef"]):
        raise ValueError("ADAPTER_PROPOSAL_FIELDS")
    fields={"step":body["stepRef"]["objectId"],"proposal":body["proposalId"],"goalRevision":body["goalRevision"]}
    fields.update({k:body[k] for k in ("originalOccurrenceRef","expectedOccurrenceHeadRevision") if k in body})
    return body["operationContractRef"]["objectId"],body["parameters"],fields,evidence


def response(call, epoch, result=None, *, status="OBSERVED", reason=None, original=None):
    row={"type":"RESPONSE","protocolVersion":VERSION,"channelEpoch":epoch,"callId":call,"status":status}
    if reason is not None:
        row["reasonCode"]=reason
    else:
        row["result"]=result
    if original is not None:
        row["originalRef"] = original
    return row


def worker(bootstrap, stream, emit):
    exact(bootstrap, "adapterLaunch profileRef selfPipe controlHandle bindingRef startDispatchRef contextManifestRef contextEpoch")
    profile = bootstrap["profileRef"]
    emit({"type":"HELLO","versions":[VERSION],"adapterDigest":adapter_digest(Path(__file__).parent),
          "profileRef":profile,"optionalFeatures":[]})
    welcome = frame(stream)
    exact(welcome, "type protocolVersion bindingRef startDispatchRef channelEpoch enabledFeatures")
    if (welcome["type"]!="WELCOME" or welcome["protocolVersion"]!=VERSION
            or welcome["enabledFeatures"]!=[] or not valid_id(welcome["channelEpoch"])
            or welcome["bindingRef"] != bootstrap["bindingRef"] or welcome["startDispatchRef"] != bootstrap["startDispatchRef"]):
        raise ValueError("ADAPTER_WELCOME_MISMATCH")
    epoch=welcome["channelEpoch"]
    control=int(bootstrap["controlHandle"])
    def call(call_id,operation,body):
        import _winapi
        try:
            _winapi.PeekNamedPipe(control,0)
        except OSError as error:
            if error.winerror not in (109,232,233):
                raise
            raise RuntimeError("ADAPTER_STOP_REQUESTED")
        emit({"type":"REQUEST","protocolVersion":VERSION,"channelEpoch":epoch,"callId":call_id,
              "operation":operation,"request":body})
        result=frame(stream)
        status=result.get("status")
        original = " originalRef" if "originalRef" in result else ""
        if status in ("REJECTED", "SUBMISSION_UNKNOWN"):
            exact(result,"type protocolVersion channelEpoch callId status reasonCode"+original)
        else:
            exact(result,"type protocolVersion channelEpoch callId status result"+original)
        if (result["type"]!="RESPONSE" or result["protocolVersion"]!=VERSION
                or result["channelEpoch"]!=epoch or result["callId"]!=call_id
                or status not in ("OBSERVED","PENDING","COMMITTED","REJECTED","SUBMISSION_UNKNOWN")
                or ("reasonCode" in result and not valid_id(result["reasonCode"]))):
            raise ValueError("ADAPTER_RESPONSE_MISMATCH")
        if status in {"REJECTED","SUBMISSION_UNKNOWN"}:
            raise RuntimeError(result["reasonCode"])
        return result["result"]
    boot=call("boot","Project",{key:bootstrap[key] for key in ("contextManifestRef", "contextEpoch")})
    if not isinstance(boot,dict):
        raise ValueError("ADAPTER_PROJECT_SHAPE")
    seq = 0
    def event(category, evidence):
        nonlocal seq
        emit({"type":"EVENT","protocolVersion":VERSION,"channelEpoch":epoch,"eventId":f"event-{seq}",
              "sequence":str(seq),"category":category,"evidenceRef":evidence})
        seq += 1
    return dict(boot,selfPipe=bootstrap["selfPipe"]),call,event,epoch
