"""Operational outbox derived from B's original responsibility and exposure.

This module never writes B, assigns an owner, settles a bill or issues a QUERY.
The original owner must use the existing authorized disposition/transfer route.
"""
from contextlib import closing
from datetime import datetime,timedelta,timezone
from pathlib import Path
import hashlib,json,sqlite3
from controller_restart_policy import encoded,digest

def stamp(value):return value.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'

def record_owned_escalation(checkpoint,policy,*,now=None):
    head=policy.snapshot()
    if not head['stopped']:raise RuntimeError('RESTART_EXHAUSTION_REQUIRED')
    with closing(sqlite3.connect(policy.path)) as db,db:
        db.executescript('CREATE TABLE IF NOT EXISTS restart_escalations(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL);'
            "CREATE TRIGGER IF NOT EXISTS restart_escalation_no_update BEFORE UPDATE ON restart_escalations BEGIN SELECT RAISE(ABORT,'immutable escalation'); END;"
            "CREATE TRIGGER IF NOT EXISTS restart_escalation_no_delete BEFORE DELETE ON restart_escalations BEGIN SELECT RAISE(ABORT,'immutable escalation'); END;")
        found=db.execute('SELECT body FROM restart_escalations WHERE id=1').fetchone()
        if found:return json.loads(found[0])
    path=Path(checkpoint);saved=json.loads(path.read_bytes());authority=Path(saved['hostConfig']['database'])
    with closing(sqlite3.connect(authority.resolve().as_uri()+'?mode=ro',uri=True)) as b:
        b.execute('BEGIN')
        work='p' if b.execute("SELECT 1 FROM actions WHERE tenant_id='t' AND domain_id='d' AND work_id='p'").fetchone() else 'risk'
        owner=b.execute("SELECT obligation_id,owner,status,revision FROM obligations WHERE tenant_id='t' AND domain_id='d' AND work_id=? AND obligation_id=?",(work,'owner:'+work)).fetchone()
        if owner is None or not owner[1]:raise RuntimeError('ORIGINAL_OWNER_REQUIRED')
        contract=b.execute("SELECT c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id=?",(work,)).fetchone()
        if contract is None:raise RuntimeError('ORIGINAL_WORK_CONTRACT_REQUIRED')
        work_deadline=json.loads(contract[0])['deadline']
        actions=b.execute("SELECT action_id,effect_knowledge,revision FROM actions WHERE tenant_id='t' AND domain_id='d' AND work_id=? ORDER BY action_id",(work,)).fetchall()
        attempts=b.execute("SELECT t.action_id,t.attempt_id,t.purpose,t.mapped_digest FROM attempts t JOIN actions a USING(tenant_id,domain_id,action_id) WHERE a.tenant_id='t' AND a.domain_id='d' AND a.work_id=? ORDER BY t.attempt_id",(work,)).fetchall()
        allocations=b.execute("SELECT allocation_id,dimension,approved,charged,outstanding FROM allocations WHERE tenant_id='t' AND domain_id='d' AND work_id=? ORDER BY allocation_id",(work,)).fetchall()
        reservations=b.execute("SELECT r.reservation_id,r.maximum,r.confirmed,r.finality FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE a.tenant_id='t' AND a.domain_id='d' AND a.work_id=? ORDER BY r.reservation_id",(work,)).fetchall()
        admitted=b.execute("SELECT body FROM facts WHERE tenant_id='t' AND domain_id='d' AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(body AS TEXT),'$.command.payload.actionRef.objectId')='p-action' AND json_extract(CAST(body AS TEXT),'$.command.payload.purpose')='EXECUTE' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1").fetchone()
        disposition=stamp(datetime.fromisoformat(json.loads(admitted[0])['admittedAt'].replace('Z','+00:00')).replace(microsecond=0)+timedelta(seconds=180)) if admitted else work_deadline
        watermark=b.execute("SELECT MAX(commit_seq) FROM facts WHERE tenant_id='t' AND domain_id='d'").fetchone()[0]
    now=now or datetime.now(timezone.utc);until=datetime.fromisoformat(disposition.replace('Z','+00:00'));expired=now>=until
    basis=dict(work=work,ownerObligation=list(owner),actions=actions,attempts=attempts,allocations=allocations,reservations=reservations,commitWatermark=watermark)
    body=dict(version='owned-restart-escalation/1',state='OWNED_REVIEW_REQUIRED',primaryBlocker='RESTART_BUDGET_EXHAUSTED',ownerAtEnqueue=owner[1],ownerAuthority='ORIGINAL_B_OBLIGATION_NOT_NEW_ASSIGNMENT',
        workRef=work,obligationRef=owner[0],outstandingRefs=[owner[0],*[v[0] for v in actions if v[1] not in ('CONFIRMED','CONFIRMED_ABSENT')],*[v[0] for v in reservations if not v[3]]],
        remainingGaps=['QUALIFIED_CONTROLLER_UNAVAILABLE','RECONCILE_ORIGINAL_EFFECT_FEES_AND_RUN_EXITS'],nextReviewAt=stamp(now if expired else min(now+timedelta(seconds=5),until)),
        originalWindowExpired=expired,originalWorkDeadline=work_deadline,originalDispositionNotAfter=disposition,escalationPath='ORIGINAL_OWNER_REVIEW_OR_AUTHORIZED_TRANSFER_AND_ORIGINAL_DISPOSITION',
        authorityDatabase=str(authority),authorityBasis=basis,authorityBasisDigest=digest(basis),checkpoint=str(path),checkpointSha256=hashlib.sha256(path.read_bytes()).hexdigest(),candidateManifestSha256=saved['candidateManifestSha256'],writerGeneration=saved['writerGeneration'],restartPolicy=head,
        bBusinessWrites=0,newExecutionOrQueryPermissions=0)
    with closing(sqlite3.connect(policy.path)) as db,db:
        db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
        if policy.read(db)[0]!=head:raise RuntimeError('RESTART_POLICY_ESCALATION_RACE')
        db.execute('INSERT OR IGNORE INTO restart_escalations VALUES(1,?)',(encoded(body),));body=json.loads(db.execute('SELECT body FROM restart_escalations WHERE id=1').fetchone()[0])
    return body
