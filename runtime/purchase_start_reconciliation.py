"""Submit preparation and stop evidence from the owned Supervisor."""

import hashlib
import json

from agentos_contracts import canonical
from kernel_client import ref, wire


def record_prepare_projection(manager, prepared_input, dispatch, receipt_id):
    from supervisor import body_digest

    supervisor = manager.supervisor
    with supervisor.lock:
        observed = supervisor.observe(dispatch)
        fingerprint, *_ = supervisor.row(dispatch)
        if (observed["state"] != "PREPARED" or observed["probe"]["authorityError"] != 5
                or fingerprint != body_digest(prepared_input)):
            raise RuntimeError("PREPARE_PROJECTION_UNPROVEN")
        manifest = prepared_input["manifest"]
        digest = {"kind": "CONTEXT_MANIFEST", "schemaVersion": "1"}
        payload = dict(digest, value=manifest["value"])
        if manifest["digest"] != dict(digest, algorithm="SHA-256",
                                      hex=hashlib.sha256(canonical(payload)).hexdigest()):
            raise RuntimeError("PREPARE_PROJECTION_DIGEST_MISMATCH")
        request = {"binding": prepared_input["binding"], "dispatch": dispatch, "receipt": receipt_id,
                   "manifest": manifest["manifestRef"]["objectId"], "digest": manifest["digest"]}
        return manager.kernel.rpc("supervisor", "reference-record-prepare-projection",
                                  request, {"environment": {receipt_id: manager.environment[receipt_id]}})


def submit_reference_phase(manager, binding, kind, witnesses):
    method, prefix = {
        "ConfirmEnvironment": ("reference-confirmation-basis", "confirm-"),
        "ActivateBinding": ("reference-activation-basis", "activate-"),
    }[kind]
    basis = manager.kernel.rpc("supervisor", method, {"binding": binding})
    return submit_reference(manager, "supervisor", prefix + binding, kind,
                            basis["targetRef"], basis["payload"], basis["expectedVersions"], witnesses)


def submit_reference(manager, role, request, kind, target, body, versions, witnesses, *, selection=None):
    journal = getattr(manager, 'services_commands', None)
    original = None if journal is None else journal.original(role, request)
    if original is not None:
        args = original['args']; command = args['command']; recorded = command['payload']
        stable = {'PrepareContinuation': ('manifest',),
                  'CommitContinuation': ('continuationRef','manifestDigest','targetRunId')}.get(kind)
        same_body = recorded == body if stable is None else all(
            key in body and key in recorded and recorded[key] == body[key] for key in stable)
        if (command.get('extensionId') != 'v40-reference-1' or command['payloadType'] != kind
                or command['targetRef'] != target or args.get('hostedSelection') != selection or not same_body):
            raise RuntimeError('SERVICES_ORIGINAL_REFERENCE_CONFLICT:' + request)
        # Reconcile UNKNOWN by its exact original B request; terminal rejections
        # remain terminal. Never regenerate basis/versions under the same ID.
        receipt = journal.rpc(role, 'submit', args, original['witnesses'])
        if receipt['status'] != 'COMMITTED':
            raise RuntimeError('COMMAND:' + json.dumps(receipt))
        return receipt['result']
    command = wire(request, kind, body, versions, manager.deadline)
    command.update(extensionId="v40-reference-1", targetRef=target)
    payload = {key: command[key] for key in (
        "protocolVersion", "schemaVersion", "extensionId", "payloadType", "targetRef",
        "expectedVersions", "payload",
    )}
    payload.update(kind="COMMAND_PAYLOAD", tenantId=target["tenantId"], authorityDomain=target["authorityDomain"])
    command["payloadDigest"]["hex"] = hashlib.sha256(canonical(payload)).hexdigest()
    args = {"command": command}
    if selection is not None:
        args["hostedSelection"] = selection
    rpc = manager.kernel.rpc if journal is None else journal.rpc
    receipt = rpc(role, "submit", args, witnesses)
    if receipt["status"] != "COMMITTED":
        raise RuntimeError("COMMAND:" + json.dumps(receipt))
    return receipt["result"]


def activate_reference_binding(manager, binding):
    return submit_reference_phase(manager, binding, "ActivateBinding", {"environment": manager.environment})


def _install(supervisor):
    supervisor.db.execute("""
        CREATE TABLE IF NOT EXISTS purchase_stop_reconciliation (
            dispatch_id TEXT PRIMARY KEY,
            denial BLOB NOT NULL,
            packet BLOB,
            receipt BLOB
        )
    """)
    supervisor.db.execute("""
        CREATE TABLE IF NOT EXISTS purchase_start_checkpoints (
            dispatch_id TEXT PRIMARY KEY,
            checkpoint BLOB NOT NULL
        )
    """)
    supervisor.db.commit()


def _checkpoint(supervisor, run):
    state = supervisor.observe(run["prepare"])
    stages = {"PREPARED": "BEFORE_CREATE", "CREATED_SUSPENDED": "BEFORE_RESUME"}
    stage = stages.get(state.get("state"))
    if stage is None:
        raise RuntimeError("DENIED_START_STAGE_UNKNOWN")
    pid, creation = state.get("pid"), state.get("creationTime")
    if (type(pid) is not int or not 0 <= pid <= 0xffffffff
            or not isinstance(creation, str) or not 1 <= len(creation) <= 20
            or not creation.isascii() or not creation.isdecimal()
            or not 0 <= int(creation) <= 0xffffffffffffffff or str(int(creation)) != creation
            or (stage == "BEFORE_CREATE" and (pid != 0 or creation != "0"))
            or (stage == "BEFORE_RESUME" and (pid == 0 or creation == "0"))):
        raise RuntimeError("DENIED_START_IDENTITY_UNPROVEN")
    return canonical({"run": {key: run[key] for key in ("binding", "prepare", "dispatch")},
                      "stage": stage, "pid": pid, "creationTime": creation})


def denied_resume_identity(run, checkpoint, receipt):
    """Bind a never-resumed real birth to its original private start checkpoint."""
    guard = receipt.get('launchGuard') or {}
    pid, creation = receipt.get('pid'), receipt.get('creationTime')
    original_run = {k: run[k] for k in ('binding', 'prepare', 'dispatch')}
    suspended = dict(run=original_run, stage='BEFORE_RESUME', pid=pid, creationTime=creation)
    late = guard.get('denialCode') == 'CREATED_AFTER_ORIGINAL_WINDOW'
    checkpoint_matches = (checkpoint == suspended)
    if late:
        checkpoint_matches = checkpoint_matches or checkpoint == dict(run=original_run, stage='BEFORE_CREATE', pid=0, creationTime='0')
    return (type(pid) is int and pid > 0 and isinstance(creation, str)
            and creation.isascii() and creation.isdecimal() and int(creation) > 0
            and checkpoint_matches
            and receipt.get('state') == 'EXITED' and receipt.get('activeProcesses') == 0
            and receipt.get('jobZeroActive') is True and receipt.get('cleanupComplete') is True
            and guard.get('createChecked') is True and guard.get('resumeChecked') is False
            and guard.get('deniedPhase') == (1 if late else 2)
            and isinstance(guard.get('denialCode'), str) and guard['denialCode'] not in ('', 'NONE'))


def checkpoint_purchase_start(supervisor, run):
    with supervisor.lock:
        body = _checkpoint(supervisor, run)
        _install(supervisor)
        supervisor.db.execute(
            "INSERT INTO purchase_start_checkpoints VALUES(?,?) ON CONFLICT(dispatch_id)"
            " DO UPDATE SET checkpoint=excluded.checkpoint",
            (run["dispatch"], body),
        )
        supervisor.db.commit()


def record_denied_start(supervisor, run):
    with supervisor.lock:
        body = _checkpoint(supervisor, run)
        _install(supervisor)
        supervisor.db.execute("INSERT OR IGNORE INTO purchase_stop_reconciliation(dispatch_id,denial) VALUES(?,?)",
                              (run["dispatch"], body))
        old, = supervisor.db.execute("SELECT denial FROM purchase_stop_reconciliation WHERE dispatch_id=?",
                                     (run["dispatch"],)).fetchone()
        if old != body:
            supervisor.db.rollback()
            raise RuntimeError("DENIED_START_IDENTITY_CONFLICT")
        supervisor.db.commit()


def recover_purchase_stops(manager):
    supervisor = manager.supervisor
    with supervisor.lock:
        _install(supervisor)
        checkpoints = dict(supervisor.db.execute(
            "SELECT c.dispatch_id,c.checkpoint FROM purchase_start_checkpoints c "
            "LEFT JOIN purchase_stop_reconciliation r USING(dispatch_id) WHERE r.dispatch_id IS NULL"
        ))
    if checkpoints:
        denied_launches = manager.kernel.rpc("supervisor", "reference-pending-purchase-stops")
        with supervisor.lock:
            for run in denied_launches:
                body = checkpoints.get(run["dispatch"])
                if body is not None and json.loads(body)["run"] == run:
                    supervisor.db.execute(
                        "INSERT OR IGNORE INTO purchase_stop_reconciliation(dispatch_id,denial) VALUES(?,?)",
                        (run["dispatch"], body),
                    )
            supervisor.db.commit()
    with supervisor.lock:
        pending = supervisor.db.execute(
            "SELECT dispatch_id,denial,packet FROM purchase_stop_reconciliation "
            "WHERE receipt IS NULL ORDER BY rowid LIMIT 16"
        ).fetchall()
    recovered = {}
    for dispatch, body, packet in pending:
        denied = json.loads(body)
        run, stage = denied["run"], denied["stage"]
        if packet is None:
            receipt = supervisor.observe(run["prepare"])
            expected = "STOPPED_BEFORE_START" if stage == "BEFORE_CREATE" else "EXITED"
            if (receipt["state"] != expected or not receipt.get("cleanupComplete")
                    or not receipt.get("jobZeroActive") or receipt.get("activeProcesses") != 0
                    or receipt.get("pid") != denied["pid"]
                    or receipt.get("creationTime") != denied["creationTime"]):
                continue
            command, witnesses = stop_observation(manager, run, stage, receipt)
            candidate = canonical({"command": command, "witnesses": witnesses})
            with supervisor.lock:
                supervisor.db.execute(
                    "UPDATE purchase_stop_reconciliation SET packet=? WHERE dispatch_id=? AND packet IS NULL",
                    (candidate, dispatch),
                )
                supervisor.db.commit()
                packet, = supervisor.db.execute(
                    "SELECT packet FROM purchase_stop_reconciliation WHERE dispatch_id=?", (dispatch,),
                ).fetchone()
        original = json.loads(packet)
        response = manager.kernel.rpc("supervisor", "submit", {"command": original["command"]}, original["witnesses"])
        if response["status"] != "COMMITTED":
            raise RuntimeError("STOP_RECONCILIATION_REJECTED:" + json.dumps(response))
        with supervisor.lock:
            supervisor.db.execute("UPDATE purchase_stop_reconciliation SET receipt=? WHERE dispatch_id=?",
                                  (canonical(response), dispatch))
            supervisor.db.commit()
        recovered[dispatch] = response
    return recovered


def stop_observation(manager, run, stage, receipt):
    binding = run["binding"]
    stop = {"stage": stage, "prepareDispatchId": run["prepare"], "receipt": receipt}
    digest = hashlib.sha256(canonical(stop)).hexdigest()
    observation = "purchase-stop-" + digest
    prior = manager.kernel.rpc("supervisor", "run", {"binding": binding})
    payload = {"bindingRef": ref(binding), "observationId": observation,
               "sourceRevision": str(int(prior["sourceRevision"]) + 1),
               "observation": "NOT_STARTED" if stage == "BEFORE_CREATE" else "EXITED",
               "exitEvidenceRef": ref("purchase-launch-exit-" + digest)}
    witness = {"payload": payload, "purchaseStop": stop, "startDispatchId": run["dispatch"],
               "jobZeroActive": receipt["jobZeroActive"], "cleanupComplete": receipt["cleanupComplete"],
               "inflightStartCleared": receipt["activeProcesses"] == 0 and receipt["cleanupComplete"],
               "neverStarted": stage == "BEFORE_CREATE"}
    if stage == "BEFORE_RESUME":
        identity = {"pid": str(receipt["pid"]), "creationTime": receipt["creationTime"]}
        native = "native-" + hashlib.sha256(canonical(identity)).hexdigest()
        payload["nativeRef"] = ref(native)
        witness.update(nativeRef=ref(native), processIdentity=identity, engineBuild={
            "kind": "APPLICATION_RELEASE", "schemaVersion": "1", "algorithm": "SHA-256",
            "hex": manager.engine_build,
        })
    command = wire(observation, "ObserveRun", payload, manager.versions(), manager.deadline)
    return command, {"runs": {observation: witness}}
