"""Dispatch a consumed Wait to the reference runtime's durable wake inbox."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from kernel_client import extension_wire


def receive_command(dispatch, domain_revision):
    wait = dispatch["waitRef"]
    domain = dict(wait, objectId=wait["authorityDomain"])
    versions = {"domain": {"ref": domain, "revision": domain_revision},
                "wait": {"ref": wait, "revision": dispatch["waitRevision"]}}
    payload = {key: dispatch[key] for key in ("waitRef", "dispatchRef", "dispatchDigest")}
    deadline = (datetime.now(timezone.utc) + timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return extension_wire("wait-receive-" + uuid4().hex, "ReceiveWaitDispatch",
                          "v40-collaboration-1", wait, payload, versions, deadline)


def dispatch_work(rpc, work, *, reader, receiver):
    """Read the B inbox after a fresh connection and offer each original ticket."""
    cursor = None
    receipts = []
    while True:
        args = {"work": work["objectId"], "limit": "16"}
        if cursor is not None:
            args["after"] = cursor
        page = rpc(reader, "wait-recovery-page", args)
        for item in page["items"]:
            if item["pendingDispatch"]:
                revision = rpc(receiver, "domain")["revision"]
                command = receive_command(item["dispatch"], revision)
                receipts.append(rpc(receiver, "submit", {"command": command}))
        cursor = page["nextAfter"]
        if len(page["items"]) < 16:
            return receipts
