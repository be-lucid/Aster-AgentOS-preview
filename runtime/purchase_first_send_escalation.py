"""Original-owner operational review after the immutable first-send ceiling.

This outbox is not a B Wait, transfer, financial settlement or new permission.
It does not infer absence from an empty Source ledger.
"""
from contextlib import closing
from datetime import datetime,timedelta,timezone
from pathlib import Path
import hashlib,json,sqlite3
from kernel_client import canonical
from purchase_authority import write_new

def record_first_send_horizon(service,*,now=None):
    path=service.root/'first-send-horizon-escalation.json'
    if path.exists():return json.loads(path.read_bytes())
    now=now or datetime.now(timezone.utc)
    with closing(sqlite3.connect(Path(service.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        ticket=service.profile['firstSendContinuation']['ticketId']
        original=db.execute("SELECT body FROM first_send_tickets WHERE tenant_id='t' AND domain_id='d' AND ticket_id=? AND old_attempt_id='p-execute'",(ticket,)).fetchone()
        if original is None:raise RuntimeError('FIRST_SEND_ORIGINAL_TICKET_REQUIRED')
        original=json.loads(original[0]);until=original['scope']['businessNotAfter']
        if now<datetime.fromisoformat(until.replace('Z','+00:00')):raise RuntimeError('FIRST_SEND_ORIGINAL_HORIZON_NOT_EXHAUSTED')
        owner=db.execute("SELECT obligation_id,owner,status,revision FROM obligations WHERE tenant_id='t' AND domain_id='d' AND obligation_id='owner:p' AND work_id='p'").fetchone()
        if owner is None or owner[1]!='purchase-owner':raise RuntimeError('FIRST_SEND_ORIGINAL_OWNER_REQUIRED')
        action=db.execute("SELECT action_id,binding_id,effect_knowledge,revision FROM actions WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action' AND work_id='p'").fetchone()
        attempt=db.execute("SELECT attempt_id,purpose,binding_id,mapped_digest FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute' AND action_id='p-action'").fetchone()
        if action is None or action[1]!='p-run:0' or attempt is None or attempt[1:3]!=('EXECUTE','p-run:0'):raise RuntimeError('FIRST_SEND_ORIGINAL_ATTEMPT_REQUIRED')
        allocations=db.execute("SELECT allocation_id,dimension,approved,charged,outstanding FROM allocations WHERE tenant_id='t' AND domain_id='d' AND work_id='p' ORDER BY allocation_id").fetchall()
        reserves=db.execute("SELECT reservation_id,maximum,confirmed,finality FROM reservations WHERE tenant_id='t' AND domain_id='d' AND reservation_id='p-action:PURCHASE:TEST_CNY_FEN'").fetchall()
        admission=db.execute("SELECT body FROM facts WHERE tenant_id='t' AND domain_id='d' AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(body AS TEXT),'$.command.payload.attemptId')='p-execute' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1").fetchone()
        if admission is None:raise RuntimeError('FIRST_SEND_ORIGINAL_ADMISSION_REQUIRED')
        disposition=datetime.fromisoformat(json.loads(admission[0])['admittedAt'].replace('Z','+00:00')).replace(microsecond=0)+timedelta(seconds=180)
        sdk=[];preparations=[]
        for target in service.root.glob('first-send-target*/intent.db'):
            with closing(sqlite3.connect(target.resolve().as_uri()+'?mode=ro',uri=True)) as journal:
                values={n:json.loads(v) for n,v in journal.execute('SELECT name,body FROM controller_intent')}
            started = values.get('sdk-started')
            denied = values.get('sdk-denied-resume-exit')
            if denied is not None:
                if started is not None or denied['run'] != values.get('sdk-run'):
                    raise RuntimeError('FIRST_SEND_HORIZON_ORIGINAL_SDK_EXIT_REQUIRED')
                started = denied['receipt']
            if started is None:
                if values.get('sdk-start-intent') is not None:
                    raise RuntimeError('FIRST_SEND_HORIZON_ORIGINAL_SDK_EXIT_REQUIRED')
                bound=values.get('result-h09')
                if bound is not None:
                    proof=values.get('expired-prepared-exit')
                    if proof is None:raise RuntimeError('FIRST_SEND_HORIZON_ORIGINAL_PREPARE_EXIT_REQUIRED')
                    binding=bound['newBindingRef']['objectId']
                    expected_ref=dict(tenantId='t',authorityDomain='d',objectId=binding)
                    image=Path(service.profile['image']).resolve();executable=image.parents[2]/'.tools/native-worker-backend/supervisor-backend.exe'
                    if (bound['newBindingRef']!=expected_ref or proof.get('binding')!=binding or proof.get('prepare')!=bound['prepareDispatchId']
                            or Path(proof['backend']['executable']).resolve()!=executable):raise RuntimeError('FIRST_SEND_HORIZON_ORIGINAL_PREPARE_EXIT_REQUIRED')
                    from services_purchase_prepared import verify_original_ledgers
                    verify_original_ledgers(service.manager.kernel.database,target.parent/'sdk-workflow/supervisor/supervisor.db',proof,binding=binding)
                    preparations.append(dict(binding=binding,prepare=proof['prepare'],backendPid=proof['backend']['pid'],originalProofDigest=hashlib.sha256(canonical(proof)).hexdigest()))
                continue
            binding=values['sdk-run']['binding']
            row=db.execute("SELECT h.observation,h.slot_state,h.body,b.admission,b.desired_mode FROM runtime_run_heads h JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE h.tenant_id='t' AND h.domain_id='d' AND h.binding_id=? AND b.work_id='p'",(binding,)).fetchone()
            if (row is None or row[:2]!=('EXITED','RELEASED') or row[3:]!=('RETIRED','STOP') or json.loads(row[2]).get('processIdentity')!=dict(pid=str(started['pid']),creationTime=started['creationTime'])):raise RuntimeError('FIRST_SEND_HORIZON_ORIGINAL_SDK_EXIT_REQUIRED')
            sdk.append(dict(binding=binding,pid=started['pid'],creationTime=started['creationTime'],headSha256=hashlib.sha256(row[2]).hexdigest()))
        basis=dict(owner=list(owner),action=list(action),attempt=list(attempt),allocations=[list(v) for v in allocations],reservations=[list(v) for v in reserves],sdkExits=sdk,preparedExits=preparations,commitWatermark=db.execute('SELECT MAX(commit_seq) FROM facts').fetchone()[0])
    stamp=lambda v:v.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
    body=dict(version='first-send-owned-escalation/1',state='OWNED_REVIEW_REQUIRED',primaryBlocker='FIRST_SEND_ORIGINAL_HORIZON_EXHAUSTED',ownerAtEnqueue=owner[1],obligationRef=owner[0],workRef='p',originalBusinessNotAfter=until,originalDispositionNotAfter=stamp(disposition),originalWindowExpired=now>=disposition,nextReviewAt=stamp(now if now>=disposition else min(now+timedelta(seconds=5),disposition)),authorityBasis=basis,authorityBasisDigest=hashlib.sha256(canonical(basis)).hexdigest(),bBusinessWrites=0,newExecutionOrQueryPermissions=0,remainingGaps=['ORIGINAL_OWNER_REVIEW_OR_AUTHORIZED_ORIGINAL_DISPOSITION','NO_FIRST_SEND_AFTER_ORIGINAL_BUSINESS_CEILING'],authority='OPERATIONAL_OUTBOX_NOT_B_WAIT_OR_NEW_ASSIGNMENT')
    body=json.loads(canonical(body));write_new(path,body);return body
