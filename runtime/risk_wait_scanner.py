"""Poll durable R Wait state through the authenticated local Host."""
from hashlib import sha256
from time import monotonic
from uuid import uuid4

from kernel_client import canonical, wire


def scan_wait(rpc, work_ref, domain_ref, deadline):
    head = rpc("risk-wait-scan-head", {"work": work_ref["objectId"]})
    if not head["needsScan"]:
        return head, None
    versions = {
        "domain": {"ref": domain_ref, "revision": rpc("domain")["revision"]},
        "risk": {"ref": work_ref, "revision": head["riskRevision"]},
    }
    command = wire("risk-scan-" + uuid4().hex, "RiskReview", {"operation": "Scan"}, versions, deadline)
    command.update(extensionId="risk-s1-1", targetRef=work_ref)
    body = {key: command[key] for key in (
        "protocolVersion", "schemaVersion", "extensionId", "payloadType", "targetRef", "expectedVersions", "payload",
    )}
    body.update(kind="COMMAND_PAYLOAD", tenantId=work_ref["tenantId"], authorityDomain=work_ref["authorityDomain"])
    command["payloadDigest"]["hex"] = sha256(canonical(body)).hexdigest()
    receipt = rpc("submit", {"command": command})
    if receipt["status"] == "COMMITTED":
        return head, receipt
    if receipt.get("error", {}).get("code") == "VERSION_CONFLICT":
        # Another actor changed the same Work. Poll the authority again.
        return head, None
    raise RuntimeError(f"Risk Wait scan rejected: {receipt.get('error', {}).get('code')}")


def run(rpc, work_ref, domain_ref, deadline, stop, on_sample):
    """Run until stopped. An owning process can restart from the persisted head."""
    while not stop.is_set():
        started = monotonic()
        head, receipt = scan_wait(rpc, work_ref, domain_ref, deadline)
        on_sample(started, monotonic(), head, receipt)
        stop.wait(max(0, started + 0.25 - monotonic()))
