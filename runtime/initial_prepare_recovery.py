"""Proposed bounded recovery of an initial, never-started prepared activity.

The old activity is fenced and retired using its real cleanup receipt. H08/H09
creates its one lawful successor; the original unbegun risk round is retained.
This module is not installed in candidate24.
"""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3

from kernel_client import canonical, ref, wire
from standing_execution import command_deadline

PROTOCOL = 'pre-begin-owner-recovery/2'
PHASES = ('INITIAL_PREPARE_FENCE', 'INITIAL_PREPARE_OBSERVE', 'INITIAL_PREPARE_BEGIN', 'INITIAL_PREPARE_DISPATCH', 'INITIAL_PREPARE_INPUTS',
          'INITIAL_PREPARE_H08', 'INITIAL_PREPARE_H09')


def require(value, message):
    if not value:
        raise RuntimeError(message)


def validate_receipt(receipt):
    expected = dict(state='STOPPED_BEFORE_START', pid=0, creationTime='0', activeProcesses=0,
                    jobZeroActive=True, cleanupComplete=True, error=0)
    require(all(receipt.get(k) == value for k, value in expected.items()), 'INITIAL_PREPARE_ACTUAL_NO_START_CLEANUP_REQUIRED')
    require(all(type(receipt[k]) is bool for k in ('jobZeroActive', 'cleanupComplete')),
            'INITIAL_PREPARE_TYPED_OS_BOOLEANS_REQUIRED')
    require(all(type(receipt[k]) is int for k in ('pid', 'activeProcesses', 'error')),
            'INITIAL_PREPARE_TYPED_OS_COUNTERS_REQUIRED')
    require(receipt.get('launchGuard', {}).get('createChecked') is False
            and receipt.get('launchGuard', {}).get('resumeChecked') is False,
            'INITIAL_PREPARE_NO_CREATE_OR_RESUME_CHECK_REQUIRED')
    require(receipt.get('probe', {}).get('isAppContainer') == 1
            and receipt.get('probe', {}).get('authorityError') == 5
            and receipt.get('probe', {}).get('credentialInherited') is False,
            'INITIAL_PREPARE_ORIGINAL_CAPSULE_REQUIRED')


def validate(data, receipt, basis):
    run = data['run']
    require(data.get('preBeginPreparation') is True and data.get('round')
            and all(k not in data for k in ('step', 'recoveryModel', 'earlyCandidateAttempted'))
            and not data.get('continued') and not data.get('preBeginPrepared')
            and 'dispatch' not in run, 'INITIAL_PREPARE_ORIGINAL_UNBEGUN_REQUIRED')
    validate_receipt(receipt)
    require(basis['binding'] == [run['binding'], 'PREPARING', 'RUN', run['prepare'], None, None, 0],
            'INITIAL_PREPARE_CURRENT_UNCONFIRMED_BINDING_REQUIRED')
    require(all(type(basis[k]) is int and basis[k] == 0 for k in
                ('localStarts', 'localSignals', 'nativeLaunches', 'nativeOperations', 'begins')),
            'INITIAL_PREPARE_NO_START_SIGNAL_OR_BEGIN_REQUIRED')
    require(basis['risk']['active'] is None and basis['risk']['wait']['resume_round'] == data['round']
            and basis['risk']['wait']['state'] in ('READY', 'CONSUMED'), 'INITIAL_PREPARE_ORIGINAL_RISK_WAIT_REQUIRED')
    require(basis['originalPacketsAbsent'] is True and basis['prepareFingerprintMatches'] is True,
            'INITIAL_PREPARE_ORIGINAL_PACKET_SCOPE_REQUIRED')


def basis(work):
    run = work.data['run']
    supervisor = work.runtime.supervisor
    tenant, domain = work.work['tenantId'], work.work['authorityDomain']
    require((tenant, domain, work.work['objectId']) == ('t', 'd', work.name), 'INITIAL_PREPARE_FIXED_TEMPLATE_SCOPE_REQUIRED')
    with closing(sqlite3.connect(Path(work.runtime.kernel.database).resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        binding = db.execute('SELECT binding_id,admission,desired_mode,prepare_dispatch,environment_ref,activation_dispatch,revision '
                             'FROM run_bindings WHERE tenant_id=? AND domain_id=? AND binding_id=?', (tenant, domain, run['binding'])).fetchone()
        risk = db.execute('SELECT body FROM risk_s1_work WHERE tenant_id=? AND domain_id=? AND work_id=?', (tenant, domain, work.name)).fetchone()
        require(binding is not None and risk is not None, 'INITIAL_PREPARE_CURRENT_ORIGINALS_REQUIRED')
        count = lambda table: db.execute('SELECT count(*) FROM ' + table + ' WHERE tenant_id=? AND domain_id=? AND binding_id=?', (tenant, domain, run['binding'])).fetchone()[0]
        launches, operations = count('runtime_launches'), count('runtime_native_operations')
        begins = db.execute("SELECT count(*) FROM command_inbox WHERE tenant_id=? AND domain_id=? AND json_extract(CAST(canonical_body AS TEXT),'$.targetRef.objectId')=? "
                            "AND json_extract(CAST(canonical_body AS TEXT),'$.payloadType')='RiskReview' AND json_extract(CAST(canonical_body AS TEXT),'$.payload.operation')='Begin'",
                            (tenant, domain, work.name)).fetchone()[0]
        stop_requests = db.execute("SELECT count(*) FROM command_inbox WHERE tenant_id=? AND domain_id=? "
            "AND json_extract(CAST(canonical_body AS TEXT),'$.payloadType')='SetRunMode' "
            "AND json_extract(CAST(canonical_body AS TEXT),'$.payload.bindingRef.objectId')=?",
            (tenant, domain, run['binding'])).fetchone()[0]
    local = supervisor.db
    starts = local.execute('SELECT count(*) FROM starts WHERE prepare_dispatch=?', (run['prepare'],)).fetchone()[0]
    signals = local.execute('SELECT count(*) FROM signals WHERE dispatch_id=?', (run['prepare'],)).fetchone()[0]
    from supervisor import body_digest
    original = local.execute('SELECT fingerprint FROM dispatches WHERE dispatch_id=?', (run['prepare'],)).fetchone()
    commands = work.runtime.services_commands
    absent = all(commands.original(role, request) is None for role, request in (
        ('coordinator', work.request_id('begin')), ('coordinator', work.request_id('model-dispatch')),
        ('supervisor', 'confirm-' + run['binding']), ('supervisor', 'activate-' + run['binding'])))
    with closing(sqlite3.connect(Path(commands.path).resolve().as_uri() + '?mode=ro', uri=True)) as command_db:
        command_db.execute('PRAGMA query_only=ON')
        local_stops = command_db.execute("SELECT count(*) FROM service_commands WHERE "
            "json_extract(CAST(packet AS TEXT),'$.args.command.payloadType')='SetRunMode' "
            "AND json_extract(CAST(packet AS TEXT),'$.args.command.payload.bindingRef.tenantId')=? "
            "AND json_extract(CAST(packet AS TEXT),'$.args.command.payload.bindingRef.authorityDomain')=? "
            "AND json_extract(CAST(packet AS TEXT),'$.args.command.payload.bindingRef.objectId')=?",
            (tenant, domain, run['binding'])).fetchone()[0]
    return dict(binding=list(binding), risk=json.loads(risk[0]), nativeLaunches=launches,
                nativeOperations=operations, begins=begins, localStarts=starts, localSignals=signals,
                originalPacketsAbsent=absent and stop_requests == 0 and local_stops == 0,
                originalStopRequests=stop_requests, originalLocalStopPackets=local_stops,
                prepareFingerprintMatches=original is not None and original[0] == body_digest(work.data['preparedInput']))


def begin(work, receipt):
    require(work.phase == 'PRE_BEGIN_PREPARED', 'INITIAL_PREPARE_EXACT_PREFIX_REQUIRED')
    try:
        validate_receipt(receipt)
    except RuntimeError as error:
        raise RuntimeError('PREPARE_ORIGINAL_NOT_READY:' + str(error)) from error
    current = basis(work)
    validate(work.data, receipt, current)
    before = json.loads(canonical(work.data))
    saved = dict(oldRun=before['run'], receipt=receipt, originalBasis=current,
                 originalRound=before['round'], originalPhase=work.phase)
    saved['scopeSha256'] = sha256(canonical(saved)).hexdigest()
    after = dict(before, initialPrepareRecovery=saved)
    work.journal.archive('initial-prepare-owner-loss:' + saved['scopeSha256'], dict(phase=work.phase, data=before))
    work.journal.promote(work.phase, before, after, PROTOCOL, next_phase='INITIAL_PREPARE_FENCE')
    work.data, work.phase = after, 'INITIAL_PREPARE_FENCE'


def validate_control(saved, role, phase, kind, request, command, witnesses):
    label = 'INITIAL_PREPARE_ORIGINAL_CONTROL_PACKET_REQUIRED'
    require((role, phase, kind) in (('operator', 'initial-prepare-fence', 'SetRunMode'),
            ('supervisor', 'initial-prepare-observe', 'ObserveRun')), label)
    require(command['requestId'] == request and command['payloadType'] == kind
            and command['targetRef'] == ref('d') and 'extensionId' not in command, label)
    binding = ref(saved['oldRun']['binding'])
    payload = command['payload']
    if kind == 'SetRunMode':
        require(payload == dict(bindingRef=binding, mode='STOP', reason='INITIAL_PREPARE_OWNER_LOSS')
                and witnesses is None, label)
    else:
        name = 'initial-prepare-exit-' + saved['scopeSha256']
        revision = payload.get('sourceRevision')
        require(type(revision) is str and revision.isascii() and revision.isdecimal()
                and str(int(revision)) == revision and int(revision) > 0, label)
        require(payload == dict(bindingRef=binding, observationId=name, sourceRevision=revision,
                observation='NOT_STARTED', exitEvidenceRef=ref(name)), label)
        expected = dict(payload=payload, prepareDispatchId=saved['oldRun']['prepare'], neverStarted=True,
            jobZeroActive=True, cleanupComplete=True, inflightStartCleared=True, initialPrepareReceipt=saved['receipt'])
        require(witnesses == dict(runs={name: expected}), label)


def submit(work, role, phase, kind, make):
    saved = work.data['initialPrepareRecovery']
    request = work.request_id(phase + '-' + saved['scopeSha256'])
    old = work.runtime.services_commands.original(role, request)
    if old is None:
        payload, entries, witnesses = make()
        args = dict(command=wire(request, kind, payload, work.versions(**entries), command_deadline()))
    else:
        args, witnesses = old['args'], old['witnesses']
        command = args['command']
        require(command['requestId'] == request and command['payloadType'] == kind
                and command['payload']['bindingRef'] == ref(saved['oldRun']['binding']), 'INITIAL_PREPARE_ORIGINAL_CONTROL_PACKET_REQUIRED')
    validate_control(saved, role, phase, kind, request, args['command'], witnesses)
    return work.committed(work.rpc(role, 'submit', args, witnesses))


def advance(work):
    saved = work.data['initialPrepareRecovery']
    old = saved['oldRun']
    runtime = work.runtime
    mode = work.rpc('operator', 'domain')['mode']
    if work.phase in ('INITIAL_PREPARE_FENCE', 'INITIAL_PREPARE_OBSERVE'):
        require(mode in ('SERVING', 'RECOVERY_ONLY'), 'INITIAL_PREPARE_CLEANUP_MODE_REQUIRED')
    else:
        require(mode == 'SERVING', 'INITIAL_PREPARE_SERVING_REQUIRED_FOR_SUCCESSOR')
    if work.phase == 'INITIAL_PREPARE_FENCE':
        def make():
            binding = work.rpc('supervisor', 'binding', dict(binding=old['binding']))
            require(binding['admission'] == 'PREPARING' and binding['desiredMode'] == 'RUN', 'INITIAL_PREPARE_FENCE_ORIGINAL_STATE')
            return dict(bindingRef=ref(old['binding']), mode='STOP', reason='INITIAL_PREPARE_OWNER_LOSS'), dict(binding=(old['binding'], int(binding['revision']))), None
        receipt = submit(work, 'operator', 'initial-prepare-fence', 'SetRunMode', make)
        work.save('INITIAL_PREPARE_OBSERVE', initialPrepareFence=receipt)
    elif work.phase == 'INITIAL_PREPARE_OBSERVE':
        def make():
            head = work.rpc('supervisor', 'run', dict(binding=old['binding']))
            name = 'initial-prepare-exit-' + saved['scopeSha256']
            payload = dict(bindingRef=ref(old['binding']), observationId=name, sourceRevision=str(int(head['sourceRevision']) + 1),
                           observation='NOT_STARTED', exitEvidenceRef=ref(name))
            witness = dict(payload=payload, prepareDispatchId=old['prepare'], neverStarted=True,
                           jobZeroActive=True, cleanupComplete=True, inflightStartCleared=True,
                           initialPrepareReceipt=saved['receipt'])
            # There is no StartDispatch/native identity to manufacture here.
            return payload, {}, dict(runs={name: witness})
        receipt = submit(work, 'supervisor', 'initial-prepare-observe', 'ObserveRun', make)
        head = work.rpc('supervisor', 'run', dict(binding=old['binding']))
        binding = work.rpc('supervisor', 'binding', dict(binding=old['binding']))
        require(head['observation'] == 'NOT_STARTED' and head['result'] == 'NONE' and head['slotState'] == 'RELEASED'
                and binding['admission'] == 'RETIRED' and binding['desiredMode'] == 'STOP', 'INITIAL_PREPARE_ORIGINAL_RETIREMENT_REQUIRED')
        runtime.supervisor.release_completed(old['prepare'])
        work.save('INITIAL_PREPARE_BEGIN', initialPrepareObservation=receipt)
    elif work.phase == 'INITIAL_PREPARE_BEGIN':
        require(work.data['round'] == saved['originalRound'] and 'step' not in work.data, 'INITIAL_PREPARE_SAME_UNBEGUN_ROUND')
        work.risk('coordinator', 'begin', 'Begin', epoch=work.lease(), round=saved['originalRound'])
        work.save('INITIAL_PREPARE_DISPATCH')
    elif work.phase == 'INITIAL_PREPARE_DISPATCH':
        step = dict(round=saved['originalRound'], ordinal='0')
        dispatched = work.risk('coordinator', 'model-dispatch', 'Dispatch', epoch=work.lease(), lane='Model', reserved=False, **step)
        step['dispatch'] = dispatched['result']['dispatch']
        work.save('INITIAL_PREPARE_INPUTS', step=step)
    elif work.phase == 'INITIAL_PREPARE_INPUTS':
        runtime.continuation_contract_ref = work.admission['contractRef']
        inputs = runtime.continuation_manifest(old['binding'], work.request_id('initial-prepare-continuation-' + saved['scopeSha256']))
        work.save('INITIAL_PREPARE_H08', initialPrepareContinuationInputs=inputs)
    elif work.phase == 'INITIAL_PREPARE_H08':
        runtime.continuation_contract_ref = work.admission['contractRef']
        prepared = runtime.prepare_continuation(old['binding'], work.request_id('initial-prepare-continuation-' + saved['scopeSha256']),
            selection=work.selection, prepared=work.data['initialPrepareContinuationInputs'])
        work.save('INITIAL_PREPARE_H09', initialPrepareContinuation=prepared)
    elif work.phase == 'INITIAL_PREPARE_H09':
        prepared = work.data['initialPrepareContinuation']
        target = work.request_id('initial-prepare-successor-' + saved['scopeSha256'])
        committed = runtime.commit_continuation(prepared, target)
        run = dict(binding=committed['newBindingRef']['objectId'], prepare=committed['prepareDispatchId'], manifest=prepared['context'])
        require(run['binding'] != old['binding'] and work.data['round'] == saved['originalRound'], 'INITIAL_PREPARE_NEW_BINDING_SAME_UNBEGUN_ROUND')
        after = dict(work.data, run=run, continued=True, preBeginPreparation=True, preBeginPrepared=False,
                     initialPrepareCommit=committed, initialPrepareOriginalRetained=True,
                     recoveryReviewReserved=True)
        for key in ('preparedInput', 'environment', 'environmentId', 'confirmation'):
            after.pop(key, None)
        work.journal.save('CONTEXT', after)
        work.data, work.phase = after, 'CONTEXT'
    else:
        raise RuntimeError('INITIAL_PREPARE_RECOVERY_PHASE_REQUIRED')
