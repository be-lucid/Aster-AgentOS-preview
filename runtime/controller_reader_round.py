"""Adopt a confirmed original Reader into its existing begun-round job.

This fixed-profile branch creates no admission, Source call or business command.
The normal executor retains ownership of Complete and the first Model step.
"""
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from kernel_client import canonical, parse_strict, ref
from hosted_risk_recovery import DurableHostedRiskEndpoints
from initial_read_recovery import initial_inventory_reply


def read_only(path):
    connection=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)
    connection.row_factory=sqlite3.Row
    connection.execute('PRAGMA query_only=ON')
    connection.execute('PRAGMA trusted_schema=OFF')
    return connection


def reader_round_candidate(original, round_id, journal):
    round_=original.get('rounds',{}).get(round_id)
    if (original.get('active')!=round_id or original.get('stop') is not None
            or original.get('question') is not None or round_ is None or round_['settled']):
        return None
    steps=round_['steps']
    if set(steps)!={'0'} or steps['0']['lane']!='Inventory':return None
    path=Path(journal)
    if not path.is_file():return None
    with closing(read_only(path)) as db:
        rows=db.execute('SELECT dispatch,lane,step FROM operations').fetchall()
    if any(row['lane']=='Model' for row in rows):return None
    inventory=[row for row in rows if row['lane']=='Inventory']
    if len(inventory)!=1:return None
    step=parse_strict(inventory[0]['step'])
    if (step.get('round')!=round_id or step.get('ordinal')!='0'
            or step.get('lane')!='Inventory' or step.get('dispatch')!=steps['0']['dispatch']
            or inventory[0]['dispatch']!=step.get('dispatch')):
        raise RuntimeError('READER_ROUND_ORIGINAL_STEP_MISMATCH')
    return step


def reader_native_basis(database, work_id, run, step, admission):
    scope=ref(work_id)
    with closing(read_only(database)) as db:
        raw=db.execute('SELECT body FROM risk_s1_work WHERE tenant_id=? AND domain_id=? AND work_id=?',
            (scope['tenantId'],scope['authorityDomain'],work_id)).fetchone()
        if raw is None:raise RuntimeError('READER_ROUND_ORIGINAL_REQUIRED')
        original=parse_strict(raw['body']);round_=original['rounds'].get(step['round'])
        if round_ is None:raise RuntimeError('READER_ROUND_ORIGINAL_REQUIRED')
        rows=db.execute('''SELECT r.operation_id,r.source_fact,p.occurrence_id,p.kind AS position_kind,
            p.step_id,p.ordinal,p.goal_revision,p.approval_binding,p.approval_id,
            n.binding_id,n.fingerprint,n.kind,n.state,b.prepare_dispatch,b.admission,
            l.dispatch_id,l.state AS launch_state,h.observation,h.slot_state,h.body AS exit_body
            FROM risk_native_steps r
            JOIN work_native_positions p USING(tenant_id,domain_id,work_id,operation_id)
            JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
            JOIN run_bindings b ON b.tenant_id=n.tenant_id AND b.domain_id=n.domain_id AND b.binding_id=n.binding_id
            JOIN runtime_launches l ON l.tenant_id=b.tenant_id AND l.domain_id=b.domain_id AND l.binding_id=b.binding_id
            JOIN runtime_run_heads h ON h.tenant_id=b.tenant_id AND h.domain_id=b.domain_id AND h.binding_id=b.binding_id
            WHERE r.tenant_id=? AND r.domain_id=? AND r.work_id=? AND r.dispatch_id=? AND b.work_id=?''',
            (scope['tenantId'],scope['authorityDomain'],work_id,step['dispatch'],work_id)).fetchall()
    if not rows:return None
    if len(rows)!=1:raise RuntimeError('READER_NATIVE_ORIGINAL_AMBIGUOUS')
    row=dict(rows[0])
    if (row['kind']!='READ' or row['position_kind']!='READ'
            or row['step_id']!='risk-round:'+step['round'] or row['ordinal']!=0
            or row['goal_revision']!=round_.get('opened_epoch')
            or row['approval_binding']!=run['binding'] or row['approval_id']!=step['dispatch']
            or row['binding_id']!=run['binding'] or row['prepare_dispatch']!=run['prepare']
            or row['dispatch_id']!=run['dispatch']
            or admission.get('operationRef')!=ref(row['operation_id'])
            or admission.get('logicalOccurrenceRef')!=ref(row['occurrence_id'])
            or admission.get('fingerprint')!=row['fingerprint']):
        raise RuntimeError('READER_NATIVE_ORIGINAL_MISMATCH')
    exit_body=parse_strict(row.pop('exit_body'))
    if (row['admission']!='RETIRED' or row['launch_state']!='EXITED'
            or row['observation']!='EXITED' or row['slot_state']!='RELEASED'
            or exit_body.get('startDispatchId')!=run['dispatch']
            or exit_body.get('jobZeroActive') is not True or exit_body.get('cleanupComplete') is not True
            or exit_body.get('inflightStartCleared') is not True):
        raise RuntimeError('READER_ROUND_CLEANUP_UNPROVEN')
    row.update(fact=parse_strict(row.pop('source_fact')),exit=exit_body,
        roundUntil=round_['until'],workUntil=original['execute_until'],contractDigest=original['contract_digest'])
    return row


class ReaderRoundRecovery(DurableHostedRiskEndpoints):
    def _model_recorded(self):
        if self.model_run is not None or self.model_event is not None:return True
        with closing(read_only(self.journal)) as db:
            return db.execute("SELECT 1 FROM operations WHERE lane='Model' LIMIT 1").fetchone() is not None

    def _adopt_job(self, step, fact):
        # BEGIN IMMEDIATE makes compare-and-fill atomic against the original
        # executor. Never create a missing job or replace its commands/identity.
        path=self.journal.parent/'executor.db'
        if not path.is_file():raise RuntimeError('READER_ORIGINAL_JOB_REQUIRED')
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=rw',uri=True)) as db, db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            identity=db.execute('SELECT singleton,work FROM identity').fetchall()
            if len(identity)!=1 or identity[0][0]!=1 or parse_strict(identity[0][1])!=ref(self.manager.work_id):
                raise RuntimeError('READER_ORIGINAL_JOB_WORK_MISMATCH')
            row=db.execute('SELECT round_id,lane,step,result FROM jobs WHERE dispatch=?',(step['dispatch'],)).fetchone()
            if (row is None or row[0]!=step['round'] or row[1]!='Inventory'
                    or parse_strict(row[2])!=step):raise RuntimeError('READER_ORIGINAL_JOB_REQUIRED')
            if row[3] is not None and parse_strict(row[3])!=fact:raise RuntimeError('READER_ORIGINAL_JOB_RESULT_CONFLICT')
            db.execute('UPDATE jobs SET result=? WHERE dispatch=? AND result IS NULL',(canonical(fact),step['dispatch']))

    def reconcile(self):
        if self._model_recorded():return super().reconcile()
        scope=ref(self.manager.work_id)
        with closing(read_only(self.manager.kernel.database)) as db:
            raw=db.execute('SELECT body FROM risk_s1_work WHERE tenant_id=? AND domain_id=? AND work_id=?',
                (scope['tenantId'],scope['authorityDomain'],self.manager.work_id)).fetchone()
        if raw is None:raise RuntimeError('READER_ROUND_ORIGINAL_REQUIRED')
        state=parse_strict(raw['body'])
        request=self.event.get('request',{})
        if (self.event.get('operation')!='RiskInventory'
                or set(request)!={'round','ordinal','dispatch','documentId'}):
            raise RuntimeError('READER_ORIGINAL_EVENT_MISMATCH')
        step=reader_round_candidate(state,self.event['request']['round'],self.journal)
        if step is None:return dict(state='NO_ORIGINAL_REQUEST')
        if any(request[key]!=step[key] for key in ('round','ordinal','dispatch')):
            raise RuntimeError('READER_ORIGINAL_EVENT_MISMATCH')
        admission=self.commands.load('admit:'+step['dispatch'])
        pending=dict(state='ORIGINAL_PENDING',lane='Inventory',dispatch=step['dispatch'])
        if admission is None:return pending
        basis=reader_native_basis(self.manager.kernel.database,self.manager.work_id,self.original,step,admission)
        if basis is None or basis['state']!='DONE':return pending
        exits=[item['receipt'] for item in getattr(self,'reader_exit_receipts',[]) if item['binding']==self.original['binding']]
        if len(exits)!=1:raise RuntimeError('READER_ROUND_CLEANUP_UNPROVEN')
        receipt=exits[0];identity=dict(pid=str(receipt.get('pid')),creationTime=str(receipt.get('creationTime')))
        if (not isinstance(receipt.get('pid'),int) or receipt['pid']<=0 or identity['creationTime'] in ('None','0')
                or receipt.get('jobZeroActive') is not True or receipt.get('cleanupComplete') is not True
                or receipt.get('activeProcesses')!=0 or basis['exit'].get('processIdentity')!=identity):
            raise RuntimeError('READER_ROUND_CLEANUP_UNPROVEN')
        request=dict(binding=self.original['binding'],dispatch=self.original['dispatch'],
            operation=admission['operationRef']['objectId'],fingerprint=admission['fingerprint'])
        try:observed=self.manager.kernel.rpc('broker','native-original-result',request,{'artifacts':self.manager.witnesses()})
        except RuntimeError as error:
            if str(error)=='HOST:NOT_VISIBLE':return pending
            raise
        reply=initial_inventory_reply(self.original,self.event,admission,observed)
        fact=parse_strict(reply['result']['content'].encode('utf-8'))
        head=self.manager.kernel.rpc('coordinator','risk-service-head',dict(work=self.manager.work_id))
        if fact!=basis['fact'] or head.get('inventoryBasis')!=fact:raise RuntimeError('READER_ORIGINAL_BASIS_CHANGED')
        cached=self.native.get('Inventory')
        if cached is not None and cached!=reply:raise RuntimeError('READER_ORIGINAL_REPLY_CONFLICT')
        self._adopt_job(step,fact)
        self._save(step,reply);self.cleaned.add(self.original['prepare'])
        adopted=dict(state='ORIGINAL_CONFIRMED',lane='Inventory',dispatch=step['dispatch'],
            originalRef=reply['originalRef'],step=step,result=fact,observed=observed,
            roundUntil=basis['roundUntil'],workUntil=basis['workUntil'],contractDigest=basis['contractDigest'])
        self._checkpoint(readerRoundOriginal=adopted,readerRoundExit=receipt)
        return adopted

    def inventory(self, step, basis, *, original):
        adopted=self.state.get('readerRoundOriginal')
        if adopted is None or adopted['step']!=step or adopted['result']!=basis:
            raise RuntimeError('READER_ORIGINAL_BASIS_REQUIRED')
        if self.original['prepare'] not in self.cleaned:raise RuntimeError('READER_ROUND_CLEANUP_UNPROVEN')
        return adopted['result']
