"""Original RPC and native transition journals owned by the hosted R3 gateway."""

from contextlib import closing, contextmanager
from hashlib import sha256
import json
import sqlite3

from capabilities import describe
from kernel_client import canonical, extension_wire, ref
from hosted_risk_services import HostedRiskEndpoints


def recovered_model_reply(call, known, observed):
    if (observed.get('state') != 'DONE' or observed.get('result') != known['result']
            or observed.get('logicalOccurrenceRef') != known['originalRef']):
        raise RuntimeError('HOSTED_RECOVERED_ORIGINAL_MISMATCH')
    return dict(call=call, status='COMMITTED', result=known['result'], originalRef=known['originalRef'])


class OriginalRpcJournal:
    def __init__(self, path, rpc):
        self.path, self.delegate = path, rpc
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS native_rpc(identity TEXT PRIMARY KEY,packet BLOB NOT NULL,receipt BLOB)")

    def load(self, key):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT receipt FROM native_rpc WHERE identity=?", (key,)).fetchone()
        result = None if row is None or row[0] is None else json.loads(row[0])
        return None if isinstance(result, dict) and "localPreAdmissionRejection" in result else result

    def known(self, key):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT 1 FROM native_rpc WHERE identity=?", (key,)).fetchone() is not None

    def replay(self, key):
        with closing(sqlite3.connect(self.path)) as db:
            packet, receipt = db.execute("SELECT packet,receipt FROM native_rpc WHERE identity=?", (key,)).fetchone()
        if receipt is not None:
            known = json.loads(receipt)
            if not isinstance(known, dict) or "localPreAdmissionRejection" not in known:
                return known
        role, method, args, witnesses = json.loads(packet)
        try:
            result = self.delegate(role, method, args, witnesses)
        except RuntimeError as error:
            # This guard is before native admission in B. It is a definite
            # rejection, so a background recovery must not acquire its first
            # send opportunity after the coordinator's lease changes.
            if method == "hosted-risk-inventory" and str(error) == "HOST:RISK_STALE_COORDINATOR":
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute("UPDATE native_rpc SET receipt=? WHERE identity=?",
                               (canonical({"localPreAdmissionRejection": str(error)}), key))
            raise
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE native_rpc SET receipt=? WHERE identity=?", (canonical(result), key))
        return result

    def recover(self):
        with closing(sqlite3.connect(self.path)) as db:
            pending = db.execute("SELECT identity FROM native_rpc WHERE receipt IS NULL ORDER BY rowid").fetchall()
        for key, in pending:
            self.replay(key)

    def rpc(self, role, method, args=None, witnesses=None, **options):
        args = args or {}
        if method == "submit":
            key = "command:" + role + ":" + args["command"]["requestId"]
        elif method == "finish":
            key = "finish:" + args["operation"]
        elif method == "hosted-risk-inventory":
            key = "admit:" + args["dispatch"]
        else:
            return self.delegate(role, method, args, witnesses, **options)
        body = canonical([role, method, args, witnesses])
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("INSERT OR IGNORE INTO native_rpc VALUES(?,?,NULL)", (key, body))
            prior, = db.execute("SELECT packet FROM native_rpc WHERE identity=?", (key,)).fetchone()
            if prior != body:
                raise RuntimeError("HOSTED_ORIGINAL_RPC_CONFLICT")
        if method == "hosted-risk-inventory":
            # A recorded send opportunity is never issued to a replacement caller.
            # Recovery queries B's current original and uses Source readback only.
            if self.load(key) is not None:
                return self.delegate(role, method, args, witnesses, **options)
        return self.replay(key)


class DurableHostedRiskEndpoints(HostedRiskEndpoints):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS transition_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),body BLOB NOT NULL)")
            row = db.execute("SELECT body FROM transition_state").fetchone()
            replies = db.execute("SELECT lane,reply FROM operations WHERE reply IS NOT NULL").fetchall()
        self.state = {} if row is None else json.loads(row[0])
        identity = [self.manager.work_id, self.original["binding"], self.target["profile"], self.selection]
        if self.state.get("identity", identity) != identity:
            raise RuntimeError("HOSTED_RECOVERY_IDENTITY_CONFLICT")
        self.state["identity"] = identity
        self.model_run = self.state.get("modelRun")
        self.model_event = self.state.get("modelEvent")
        self.handoff = self.state.get("handoff")
        self.finished = set(self.state.get("finished", []))
        self.cleaned = set(self.state.get("cleaned", []))
        self.native = {lane: json.loads(reply) for lane, reply in replies}
        self.original_rpc = self.manager.kernel.rpc
        self.commands = OriginalRpcJournal(self.journal, self.original_rpc)
        self._checkpoint()

    def _checkpoint(self, **fields):
        self.state.update(fields, modelRun=self.model_run, modelEvent=self.model_event, handoff=self.handoff,
                          finished=sorted(self.finished), cleaned=sorted(self.cleaned))
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("INSERT INTO transition_state VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET body=excluded.body",
                       (canonical(self.state),))

    @contextmanager
    def original_commands(self):
        self.manager.kernel.rpc = self.commands.rpc
        try:
            self.commands.recover()
            yield
        finally:
            self.manager.kernel.rpc = self.original_rpc

    def _finish(self, run):
        if run["prepare"] in self.cleaned:
            return
        if run["prepare"] not in self.finished:
            event = self._event(run)
            if event["event"] != "finished":
                raise RuntimeError("HOSTED_RISK_UNEXPECTED_REQUEST")
            self.finished.add(run["prepare"])
            self._checkpoint()
        receipt = self.manager.supervisor.wait_cleanup(run["prepare"])
        if not receipt["jobZeroActive"] or not receipt["cleanupComplete"] or receipt["exitCode"] != 0:
            raise RuntimeError("HOSTED_RISK_CLEANUP_UNPROVEN")
        current = self.manager.kernel.rpc("supervisor", "run", {"binding": run["binding"]})
        if current["observation"] != "EXITED":
            self.manager.observation(run, receipt, "EXITED", "FINISHED")
        self.cleaned.add(run["prepare"])
        self._checkpoint()

    def inventory(self, step, basis, *, original):
        with self.original_commands():
            # The independent, read-only fixture is keyed by the original dispatch.
            # It can prove an absent read and register that same first read after a cut.
            return super().inventory(step, basis, original=False)

    def _phase_result(self, role, request, action):
        key = "command:" + role + ":" + request
        receipt = self.commands.replay(key) if self.commands.known(key) else None
        if receipt is not None:
            if receipt["status"] != "COMMITTED":
                raise RuntimeError("HOSTED_ORIGINAL_PHASE_REJECTED")
            return receipt["result"]
        return action()

    def _target(self):
        target = self.target
        self.manager.supervisor, self.manager.engine = target["supervisor"], target["engine"]
        self.manager.profile, self.manager.qualification = target["profile"], target["qualification"]
        self.manager.engine_build = target["build"]
        self.manager.capabilities = describe(target["supervisor"])
        if self.state.get("environment"):
            self.manager.environment = self.state["environment"]

    def recovery_predecessor(self):
        return self.state.get('hostRecovery', {}).get('oldBinding', self.original['binding'] if hasattr(self, 'original') else None)

    def retire_host_worker(self):
        """Use private backend cleanup, never restore vanished OS handles or sessions."""
        if self.model_run is None:
            raise RuntimeError('HOSTED_HOST_LOSS_RUN_REQUIRED')
        self._target()
        run = self.model_run
        with self.original_commands():
            activation=self.commands.load('command:supervisor:activate-'+run['binding'])
            if 'dispatch' not in run and activation is not None and activation.get('status')=='COMMITTED':
                run['dispatch']=activation['result']['startDispatchId']
                self._checkpoint()
        receipt = self.manager.supervisor.wait_cleanup(run['prepare'])
        if not receipt['jobZeroActive'] or not receipt['cleanupComplete'] or receipt['activeProcesses'] != 0:
            raise RuntimeError('HOSTED_HOST_EXIT_UNPROVEN')
        if not receipt.get('pid'):
            # Adopt NOT_STARTED under the actual prepare identity. Only B's
            # confirmed retirement releases the slot; no launch is invented.
            self.close()
            self._checkpoint(hostLoss=dict(run=run,receipt=receipt,
                preparePending=self.state.get('prepareCleanupPendingAdoption',False)))
            return self.state['hostLoss']
        current = self.manager.kernel.rpc('supervisor', 'binding', {'binding': run['binding']})
        if current['admission'] != 'RETIRED':
            self.manager.command('operator', 'host-loss-stop-' + run['binding'], 'SetRunMode',
                dict(bindingRef=ref(run['binding']), mode='STOP', reason='Owned gateway host exited'),
                {'binding': (run['binding'], int(current['revision']))})
            self.manager.observation(run, receipt, 'EXITED', 'STOPPED')
        self.cleaned.add(run['prepare'])
        self._checkpoint(hostLoss=dict(run=run, receipt=receipt))
        return self.state['hostLoss']

    def continue_after_host_loss(self, selection):
        if self.needs_recovery_generation():
            loss = self.state.get('hostLoss')
            if loss is None or loss['run']['prepare'] not in self.cleaned:
                raise RuntimeError('HOSTED_HOST_EXIT_UNPROVEN')
            # Adopt a confirmed original before freezing the successor's H08 basis.
            self.reconcile()
            original_request = (self.model_event['request'] if self.model_event is not None
                                else self.state.get('hostRecovery',{}).get('originalRequest'))
            previous=self.state.get('hostRecovery')
            if previous is not None:
                self.state.setdefault('hostRecoveries',[]).append(previous)
            recovery = dict(oldBinding=loss['run']['binding'], generation=1 if previous is None else previous['generation']+1,
                            selection=selection, originalRequest=original_request)
            for name in ('prepared', 'bound', 'preparedOs', 'receiptId', 'started', 'environment',
                         'successorReply','successorOriginalRead','hostRecoveryReady'):
                self.state.pop(name, None)
            self.handoff = self.model_run = self.model_event = None
            self._checkpoint(hostRecovery=recovery)
        with closing(sqlite3.connect(self.journal)) as db:
            recorded = db.execute("SELECT step FROM operations WHERE lane='Model'").fetchall()
        if len(recorded) != 1:
            raise RuntimeError('HOSTED_ORIGINAL_MODEL_BASIS_REQUIRED')
        step = json.loads(recorded[0][0])
        # A replay can enter before any new modelRun was saved. The old
        # predecessor is terminal metadata; OS work belongs to the live target.
        self._target()
        with self.original_commands():
            self._transition(step)
            if 'Model' in self.native:
                known = self.native['Model']
                prior = self.state['hostRecovery']['originalRequest']
                if self.model_event['request'] != prior:
                    raise RuntimeError('HOSTED_RECOVERED_MODEL_REQUEST_CONFLICT')
                observed = self.manager.kernel.rpc('broker', 'occurrence-original',
                    dict(binding=self.model_run['binding'], occurrence=known['originalRef']['objectId']),
                    {'artifacts': self.manager.witnesses()})
                reply = recovered_model_reply(self.model_event['call'], known, observed)
                self._checkpoint(successorReply=reply, successorOriginalRead=observed)
        self._checkpoint(hostRecoveryReady=True)

    def needs_recovery_generation(self):
        loss=self.state.get('hostLoss')
        if loss is None or loss['run']['prepare'] not in self.cleaned:
            raise RuntimeError('HOSTED_HOST_EXIT_UNPROVEN')
        return loss['run']['binding']!=self.state.get('hostRecovery',{}).get('oldBinding')

    def _transition(self, step):
        from purchase_start_reconciliation import record_prepare_projection, submit_reference_phase
        manager = self.manager
        predecessor = self.recovery_predecessor()
        selection = self.state.get('hostRecovery', {}).get('selection', self.selection)
        identity = step['dispatch'] if 'hostRecovery' not in self.state else step['dispatch'] + ':' + predecessor
        name = "r3-hosted-" + sha256(identity.encode()).hexdigest()[:16]
        if self.handoff is None:
            prepared = self.state.get("prepared")
            if prepared is None:
                prepared = manager.continuation_manifest(predecessor, name)
                self._checkpoint(prepared=prepared)
            result = self._phase_result("operator", name + "-prepare", lambda:
                manager.prepare_continuation(predecessor, name, selection=selection,
                                             prepared=prepared)["result"])
            self.handoff = dict(prepared, result=result)
            self._checkpoint()
        bound = self.state.get("bound")
        if bound is None:
            bound = self._phase_result("operator", name + "-run-commit", lambda:
                manager.commit_continuation(self.handoff, name + "-run"))
            self._checkpoint(bound=bound)
        if self.model_run is None:
            self.model_run = dict(binding=bound["newBindingRef"]["objectId"], prepare=bound["prepareDispatchId"],
                manifest=self.handoff["context"], adapterProofRef=selection["proofRef"],
                adapterProofDigest=selection["proofDigest"], hostedMapping=selection["mapping"])
            self._checkpoint()
        run = self.model_run
        if not self.state.get("preparedOs"):
            manager.kernel.rpc("supervisor", "hosted-prepare", {"binding": run["binding"], "dispatch": run["prepare"]})
            prepared_input = dict(binding=run["binding"], manifest=run["manifest"], adapter=str(manager.supervisor.adapter))
            observed = manager.supervisor.prepare(run["prepare"], prepared_input, manager.kernel.database)
            if observed["probe"]["authorityError"] != 5:
                raise RuntimeError("AUTHORITY_NOT_PRIVATE")
            rid = "environment-" + run["binding"]
            manager.environment = {rid: dict(bindingId=run["binding"], prepareDispatchId=run["prepare"],
                environmentId="appcontainer-" + run["binding"], profile="DEV_SYNTHETIC", notAfter=manager.deadline)}
            record_prepare_projection(manager, prepared_input, run["prepare"], rid)
            self._checkpoint(preparedOs=True, environment=manager.environment, receiptId=rid)
        rid = self.state["receiptId"]
        qualification = manager.qualification
        witnesses = {"environment": manager.environment, "engine-attestations": {"environment:" + run["binding"]:
            dict(profileRef=manager.profile["profileRef"], receiptRef=ref(rid),
                 coverageClass="HOSTED_OS", qualificationKey=qualification["key"],
                 environmentDigest=qualification["environmentDigest"], policyDigest=qualification["policyDigest"])}}
        self._phase_result("supervisor", "confirm-" + run["binding"], lambda:
            submit_reference_phase(manager, run["binding"], "ConfirmEnvironment", witnesses))
        activated = self._phase_result("supervisor", "activate-" + run["binding"], lambda:
            submit_reference_phase(manager, run["binding"], "ActivateBinding", {"environment": manager.environment}))
        run["dispatch"] = activated["startDispatchId"]
        self._checkpoint()
        if not self.state.get("started"):
            manager.start(run, {"task": "Review the current inventory.",
                "riskModelStep": {key: step[key] for key in ("round", "ordinal", "dispatch")}})
            channel = manager.supervisor.adapter_channels.get(run["prepare"])
            if channel is None:
                raise RuntimeError("HOSTED_ORIGINAL_START_CHANNEL_REQUIRED")
            if "projectionRecheck" not in channel:
                manager.supervisor.authorize_projection(run["prepare"], lambda: manager.kernel.rpc("supervisor",
                    "adapter-project", {"binding": run["binding"], "dispatch": run["dispatch"]},
                    {"environment": manager.environment, "artifacts": manager.witnesses()}) is True)
            self._checkpoint(started=True)
        if self.model_event is None:
            self.model_event = self._event(run)
            self._checkpoint()

    def model(self, step, fact, *, original):
        self._record(step)
        if "Model" in self.native:
            return self.native["Model"]["result"]
        if self.state.get("modelFact", fact) != fact:
            raise RuntimeError("HOSTED_ORIGINAL_MODEL_BASIS_CONFLICT")
        self._checkpoint(modelFact=fact)
        self._target()
        with self.original_commands():
            self._transition(step)
            expected = {key: step[key] for key in ("round", "ordinal", "dispatch")}
            if self.model_event.get("operation") != "RiskModel" or self.model_event["request"]["riskModelStep"] != expected:
                raise RuntimeError("HOSTED_MODEL_STEP_MISMATCH")
            admission = self.commands.load("admit:" + step["dispatch"])
            if admission is not None:
                parameters = self.model_event["request"]["parameters"]
                result = self.model_source.read_original(step, fact, parameters)
                if result is None:
                    raise RuntimeError("HOSTED_ORIGINAL_MODEL_PENDING")
                self.manager.finish(admission["operationRef"]["objectId"], admission, result, True)
                reply = dict(call=self.model_event["call"], status="COMMITTED", result=result,
                             originalRef=admission["logicalOccurrenceRef"])
            else:
                reply = self.manager.adapter_reply(self.model_run, self.model_event,
                    lambda parameters: self.model_source.invoke(step, fact, parameters))
            self._save(step, reply)
            return reply["result"]

    def reconcile(self):
        # Original observation and metering may finish after the business round
        # stopped, or while B is RECOVERY_ONLY. Completing that confirmed original
        # step settles its existing hold; this path never starts a Run, invokes
        # Source, dispatches another step, or submits a Candidate.
        if self.model_run is None or self.model_event is None:
            return {"state": "NO_ORIGINAL_REQUEST"}
        with closing(sqlite3.connect(self.journal)) as db:
            recorded = db.execute("SELECT step FROM operations WHERE lane='Model'").fetchall()
        if len(recorded) != 1 or self.state.get("modelFact") is None:
            raise RuntimeError("HOSTED_ORIGINAL_MODEL_BASIS_REQUIRED")
        step = json.loads(recorded[0][0])
        admission = self.commands.load("admit:" + step["dispatch"])
        if admission is None:
            return {"state": "NO_CONFIRMED_ADMISSION"}
        known = self.native.get("Model")
        result = known["result"] if known is not None else self.model_source.read_original(
            step, self.state["modelFact"], self.model_event["request"]["parameters"])
        if result is None:
            return {"state": "ORIGINAL_PENDING"}
        self._target()
        with self.original_commands():
            self.manager.finish(admission["operationRef"]["objectId"], admission, result, True)
            reply = dict(call=self.model_event["call"], status="COMMITTED", result=result,
                         originalRef=admission["logicalOccurrenceRef"])
            self._save(step, reply)
            head = self.manager.kernel.rpc("coordinator", "risk-service-head", {"work": self.manager.work_id})
            if head["pendingStep"] == step:
                domain = self.manager.kernel.rpc("runner", "domain")
                versions = {"domain": {"ref": ref("d"), "revision": domain["revision"]},
                            "risk": {"ref": ref(self.manager.work_id), "revision": head["riskRevision"]}}
                payload = dict(operation="Complete", evidence=sha256(canonical(result)).hexdigest(),
                               **{key: step[key] for key in ("round", "ordinal", "dispatch")})
                request = "original-model-complete-" + sha256(canonical([step, versions])).hexdigest()
                command = extension_wire(request, "RiskReview", "risk-s1-1", ref(self.manager.work_id),
                                         payload, versions, self.manager.deadline)
                receipt = self.manager.kernel.rpc("runner", "submit", {"command": command})
                if receipt["status"] != "COMMITTED":
                    raise RuntimeError("HOSTED_ORIGINAL_COMPLETION_REJECTED:" + receipt["error"]["code"])
        return {"state": "ORIGINAL_CONFIRMED", "dispatch": step["dispatch"], "originalRef": reply["originalRef"],
                "step": step, "result": result}

    def _retire_unstarted(self, run, receipt):
        """Adopt the real prepare's terminal cleanup; a launch ID is optional."""
        if (receipt.get('pid') != 0 or receipt.get('creationTime') != '0'
                or receipt.get('state') != 'STOPPED_BEFORE_START'
                or not receipt.get('jobZeroActive') or not receipt.get('cleanupComplete')
                or receipt.get('activeProcesses') != 0):
            raise RuntimeError('HOSTED_PREPARE_CLEANUP_UNPROVEN')
        manager=self.manager;binding=run['binding']
        current=manager.kernel.rpc('supervisor','binding',{'binding':binding})
        if current['prepareDispatchId']!=run['prepare']:
            raise RuntimeError('HOSTED_ORIGINAL_PREPARE_CONFLICT')
        activation=current['startDispatchId']
        if 'dispatch' in run and run['dispatch']!=activation:
            raise RuntimeError('HOSTED_ORIGINAL_START_CONFLICT')
        if activation is not None:
            run['dispatch']=activation
            self._checkpoint()
        if current['desiredMode']!='STOP':
            manager.command('operator','hosted-original-stop-'+binding,'SetRunMode',
                dict(bindingRef=ref(binding),mode='STOP',reason='Original prepare fully cleaned'),
                {'binding':(binding,int(current['revision']))})
        name='hosted-no-start-'+sha256(canonical(receipt)).hexdigest()
        key='command:supervisor:'+name
        if self.commands.known(key):
            # Commit may precede the local checkpoint. Replay the original
            # revision/versions/witness instead of creating a newer observation.
            result=self.commands.replay(key)
        else:
            prior=manager.kernel.rpc('supervisor','run',{'binding':binding})
            payload=dict(bindingRef=ref(binding),observationId=name,
                sourceRevision=str(int(prior['sourceRevision'])+1),observation='NOT_STARTED',
                exitEvidenceRef=ref('hosted-exit-'+sha256(canonical(receipt)).hexdigest()))
            witness=dict(payload=payload,prepareDispatchId=run['prepare'],jobZeroActive=True,
                cleanupComplete=True,inflightStartCleared=True,neverStarted=True,originalPrepareExit=receipt)
            if activation is not None:witness['startDispatchId']=activation
            from kernel_client import wire
            command=wire(name,'ObserveRun',payload,manager.versions(),manager.deadline)
            result=manager.kernel.rpc('supervisor','submit',{'command':command},{'runs':{name:witness}})
        if (result['status']!='COMMITTED'
                or manager.kernel.rpc('supervisor','run',{'binding':binding})['slotState']!='RELEASED'
                or manager.kernel.rpc('supervisor','binding',{'binding':binding})['admission']!='RETIRED'):
            raise RuntimeError('HOSTED_ORIGINAL_STOP_UNPROVEN')
        self.cleaned.add(run['prepare'])
        self._checkpoint(prepareCleanupPendingAdoption=False,prepareCleanupAdopted=dict(
            prepareDispatchId=run['prepare'],observationRequestId=name,receipt=result))

    def close(self):
        if self.state.get('successorReply') and self.model_run['prepare'] not in self.cleaned:
            self._target()
            self.manager.supervisor.respond(self.model_run['prepare'], self.state['successorReply'])
            self._finish(self.model_run)
        with self.original_commands():
            if self.model_run is not None and (self.model_run["prepare"] not in self.cleaned
                    or self.state.get('prepareCleanupPendingAdoption')):
                self._target()
                observed = self.manager.supervisor.observe(self.model_run["prepare"])
                if not observed.get("pid"):
                    self.manager.supervisor.stop(self.model_run["prepare"], "hosted-original-no-start")
                    receipt = self.manager.supervisor.wait_cleanup(self.model_run["prepare"])
                    self._retire_unstarted(self.model_run,receipt)
            super().close()
