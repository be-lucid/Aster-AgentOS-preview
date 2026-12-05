"""Bounded owner transitions for the existing standing R/P contracts."""
from contextlib import closing
from copy import copy
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
import json,sqlite3,time
from kernel_client import canonical,ref,wire,extension_wire
from standing_execution import StandingRiskWork
from standing_cooperative import OriginalIoPump,decode_packet
from supervisor import TERMINAL

SOURCE_FIRST_PROTOCOL='source-first-native-validation/1'
PRE_BEGIN_PROTOCOL='pre-begin-native-prepare/1'
INITIAL_PREPARE_PROTOCOL='pre-begin-owner-recovery/2'
PHASE_PROTOCOLS=(SOURCE_FIRST_PROTOCOL,PRE_BEGIN_PROTOCOL,INITIAL_PREPARE_PROTOCOL)

class PhaseJournal:
    def __init__(self,path,message,identity):
        self.path=path;self.message=message;raw=canonical(identity)
        with closing(self.connect()) as db,db:
            db.execute('CREATE TABLE IF NOT EXISTS standing_phases(message TEXT PRIMARY KEY,identity BLOB NOT NULL,body BLOB NOT NULL)')
            db.execute('INSERT OR IGNORE INTO standing_phases VALUES(?,?,?)',(message,raw,canonical(dict(phase='ENROLL',data={}))))
            stored=db.execute('SELECT identity FROM standing_phases WHERE message=?',(message,)).fetchone()[0]
            if stored not in (raw,*(canonical(dict(identity,phaseProtocol=p)) for p in PHASE_PROTOCOLS)):
                raise RuntimeError('STANDING_PHASE_IDENTITY')
        self.identity=stored;self.base_identity=identity
        self.protocol=json.loads(stored).get('phaseProtocol')
    def connect(self):
        db=sqlite3.connect(self.path,timeout=0);db.execute('PRAGMA synchronous=FULL');return db
    def load(self):
        with closing(self.connect()) as db:return json.loads(db.execute('SELECT body FROM standing_phases WHERE message=?',(self.message,)).fetchone()[0])
    def save(self,phase,data):
        with closing(self.connect()) as db,db:
            if db.execute('UPDATE standing_phases SET body=? WHERE message=? AND identity=?',
                    (canonical(dict(phase=phase,data=data)),self.message,self.identity)).rowcount!=1:
                raise RuntimeError('STANDING_PHASE_WRITER_FENCED')
    def promote_source_first(self,phase,before,after):
        protocol=self.protocol if self.protocol in (PRE_BEGIN_PROTOCOL,INITIAL_PREPARE_PROTOCOL) else SOURCE_FIRST_PROTOCOL
        self.promote(phase,before,after,protocol)
    def promote_pre_begin(self,phase,before,after):
        self.promote(phase,before,after,PRE_BEGIN_PROTOCOL,next_phase='PRE_BEGIN_CONTEXT')
    def promote(self,phase,before,after,protocol,*,next_phase=None):
        if protocol not in PHASE_PROTOCOLS:raise RuntimeError('STANDING_PHASE_IDENTITY')
        identity=canonical(dict(self.base_identity,phaseProtocol=protocol))
        with closing(self.connect()) as db,db:
            db.execute('BEGIN IMMEDIATE')
            changed=db.execute('UPDATE standing_phases SET identity=?,body=? WHERE message=? AND identity=? AND body=?',
                (identity,canonical(dict(phase=next_phase or phase,data=after)),self.message,self.identity,
                 canonical(dict(phase=phase,data=before)))).rowcount
            if changed!=1:raise RuntimeError('STANDING_PHASE_WRITER_FENCED')
        self.identity=identity;self.protocol=protocol
    def archive(self,identity,data):
        with closing(self.connect()) as db,db:
            db.execute('CREATE TABLE IF NOT EXISTS standing_phase_history(message TEXT,identity TEXT,body BLOB NOT NULL,PRIMARY KEY(message,identity))')
            raw=canonical(data);db.execute('INSERT OR IGNORE INTO standing_phase_history VALUES(?,?,?)',(self.message,identity,raw))
            if db.execute('SELECT body FROM standing_phase_history WHERE message=? AND identity=?',(self.message,identity)).fetchone()[0]!=raw:raise RuntimeError('STANDING_PHASE_HISTORY_CONFLICT')


def model_exchange(model):
    # This closure has no Managed/Kernel/claim callback. It exchanges only an
    # immutable, already admitted original Provider packet.
    def exchange(raw):
        packet=decode_packet(raw);request=packet['request']
        send_packet=getattr(model,'send_original_packet',None)
        if send_packet is not None:result=send_packet(packet)
        else:
            send=getattr(model,'send_original',None)
            result=send(request['parameters'],request['modelSourceRequest']) if send else model(request['parameters'])
        return canonical(result)
    return exchange


class CoordinatorReviewJournal:
    """Separate CAS lineage; it never rewrites the owner's phase/CLEANUP state."""
    def __init__(self,path,identity):
        self.path=Path(path);self.identity=canonical(identity)
        with closing(self.connect()) as db,db:
            db.execute('CREATE TABLE IF NOT EXISTS coordinator_review_lineage(identity BLOB PRIMARY KEY,body BLOB NOT NULL)')
            db.execute('INSERT OR IGNORE INTO coordinator_review_lineage VALUES(?,?)',
                       (self.identity,canonical(dict(mapping={},history=[]))))
    def connect(self):
        db=sqlite3.connect(self.path,timeout=0);db.execute('PRAGMA synchronous=FULL');return db
    def load(self):
        with closing(self.connect()) as db:
            return json.loads(db.execute('SELECT body FROM coordinator_review_lineage WHERE identity=?',(self.identity,)).fetchone()[0])
    def save(self,before,after):
        with closing(self.connect()) as db,db:
            db.execute('BEGIN IMMEDIATE')
            changed=db.execute('UPDATE coordinator_review_lineage SET body=? WHERE identity=? AND body=?',
                (canonical(after),self.identity,canonical(before))).rowcount
            if changed!=1:raise RuntimeError('COORDINATOR_REVIEW_LINEAGE_CHANGED')


class PhasedStandingWork(StandingRiskWork):
    def __init__(self,*args,**options):
        super().__init__(*args,**options)
        self.mandate=args[1]['body']['mandateRef']
        self.requires_prompt=bool(args[1]['body'].get('assetWaitRef'))
        self.journal=PhaseJournal(self.runtime.root/'standing-phases.db',self.message,
            dict(workRef=self.work,admissionRef=self.admission['admissionRef'],deadline=self.runtime.deadline))
        saved=self.journal.load();self.phase=saved['phase'];self.data=saved['data']
        self.minimum=self.data.get('minimum',self.minimum)
        if self.data.get('environment'):self.runtime.environment=self.data['environment']

    def request_id(self,phase):
        return super().request_id(getattr(self,'data',{}).get('requestPrefix','')+phase)

    def review_current(self,inventory_db):
        """Explicit current-epoch control commands; legacy review stays unchanged.

        An authenticated durable stale-coordinator rejection is retained before
        a new Take/Inspect opportunity. UNKNOWN is never a new opportunity.
        """
        verified=self.receipt('reviewer','verify')
        if verified is not None:return verified
        prefix=self.data.get('requestPrefix','')
        round_id=(self.head().get('wait') or {}).get('resume_round')
        if not isinstance(round_id,str) or not round_id:raise RuntimeError('STANDING_ORIGINAL_WAIT_REQUIRED')
        identity=dict(message=self.message,work=self.work,prefix=prefix,round=round_id,deadline=self.runtime.deadline)
        journal=CoordinatorReviewJournal(self.journal.path.parent/'standing-review-coordinators.db',identity)
        state=journal.load()
        def request(phase,mapping):
            return StandingRiskWork.request_id(self,prefix+mapping.get(phase,phase))
        def new_phase(phase,original,epoch):
            return phase+'-current-coordinator-'+sha256(canonical([
                self.work,prefix,original['command']['requestId'],original['command']['payload']['round'],epoch])).hexdigest()
        if (not isinstance(state,dict) or set(state)!={'mapping','history'}
                or not isinstance(state['mapping'],dict) or not isinstance(state['history'],list)
                or len(state['history'])>3):raise RuntimeError('COORDINATOR_REVIEW_LINEAGE_INVALID')
        mapping={}
        for item in state['history']:
            if not isinstance(item,dict) or set(item)!={'phase','original','epoch','newPhase'}:
                raise RuntimeError('COORDINATOR_REVIEW_LINEAGE_INVALID')
            phase=item['phase'];role={'patch':'coordinator','settle':'reviewer'}.get(phase)
            if role is None:raise RuntimeError('COORDINATOR_REVIEW_LINEAGE_INVALID')
            rid=request(phase,mapping);original=self.rpc(role,'request',dict(request=rid))
            if (original!=item['original'] or not self._stale_review_original(original,rid,phase)
                    or original['command']['payload']['round']!=round_id
                    or type(item['epoch']) is not str or not item['epoch'].isascii() or not item['epoch'].isdecimal()
                    or str(int(item['epoch']))!=item['epoch'] or int(item['epoch'])<=int(original['command']['payload']['epoch'])
                    or item['newPhase']!=new_phase(phase,original,item['epoch'])):
                raise RuntimeError('COORDINATOR_REVIEW_LINEAGE_INVALID')
            mapping[phase]=item['newPhase']
        if mapping!=state['mapping']:raise RuntimeError('COORDINATOR_REVIEW_LINEAGE_INVALID')
        # After reconstruction, absence is not evidence that the mapped packet
        # was never sent. Read its exact B original before any further Take.
        for phase in mapping:
            role='coordinator' if phase=='patch' else 'reviewer'
            rid=request(phase,mapping);original=self.rpc(role,'request',dict(request=rid))
            if original is None:raise RuntimeError('COORDINATOR_REVIEW_ORIGINAL_UNKNOWN')
            latest=next(item for item in reversed(state['history']) if item['phase']==phase)
            command=original.get('command',{});receipt=original.get('result',{})
            if (command.get('requestId')!=rid or command.get('targetRef')!=self.work
                    or command.get('payloadType')!='RiskReview' or command.get('extensionId')!='risk-s1-1'
                    or command.get('payload')!=dict(operation='Patch' if phase=='patch' else 'Settle',round=round_id,epoch=latest['epoch'])
                    or receipt.get('requestId')!=rid or receipt.get('status') not in ('COMMITTED','REJECTED')):
                raise RuntimeError('COORDINATOR_REVIEW_LINEAGE_INVALID')
        while True:
            view=copy(self)
            view.request_id=lambda phase:request(phase,state['mapping'])
            try:return StandingRiskWork.review(view,inventory_db)
            except RuntimeError as failure:
                rejected=failure.args[0] if failure.args else None
                if not isinstance(rejected,dict) or len(state['history'])>=3:raise
                phase=next((p for p in ('patch','settle') if rejected.get('requestId')==request(p,state['mapping'])),None)
                if phase is None:raise
                role='coordinator' if phase=='patch' else 'reviewer'
                rid=request(phase,state['mapping']);original=self.rpc(role,'request',dict(request=rid))
                if not self._stale_review_original(original,rid,phase) or original['result']!=rejected:raise
                current=self.head();wait=current.get('wait') or {}
                if wait.get('resume_round')!=original['command']['payload']['round']:raise
                epoch=view.lease()
                if int(epoch)<=int(original['command']['payload']['epoch']):raise
                fresh=new_phase(phase,original,epoch)
                updated=dict(mapping=dict(state['mapping'],**{phase:fresh}),history=state['history']+[
                    dict(phase=phase,original=original,epoch=epoch,newPhase=fresh)])
                # Persist complete originals and deterministic next identity
                # before calling risk()/ServicesCommands with any new packet.
                journal.save(state,updated);state=updated

    def _stale_review_original(self,original,request,phase):
        if not isinstance(original,dict):return False
        command=original.get('command',{});receipt=original.get('result',{});payload=command.get('payload',{})
        epoch=payload.get('epoch')
        return (command.get('requestId')==request and command.get('targetRef')==self.work
            and command.get('payloadType')=='RiskReview' and command.get('extensionId')=='risk-s1-1'
            and set(payload)=={'operation','round','epoch'} and payload.get('operation')=={'patch':'Patch','settle':'Settle'}[phase]
            and isinstance(payload.get('round'),str) and bool(payload['round'])
            and type(epoch) is str and epoch.isascii() and epoch.isdecimal() and str(int(epoch))==epoch and int(epoch)>0
            and receipt.get('requestId')==request and receipt.get('status')=='REJECTED' and receipt.get('resultingVersions')=={}
            and receipt.get('error',{}).get('code')=='RISK_STALE_COORDINATOR'
            and receipt.get('error',{}).get('durableAdmission') is True)

    def save(self,phase,**fields):
        self.data.update(fields);self.journal.save(phase,self.data);self.phase=phase

    def _validation_identity(self):
        run=self.data.get('run',{})
        return dict(binding=run.get('binding'),round=self.data.get('step',{}).get('round'),
            candidateRequest=self.request_id('candidate'),
            terminalDigest=sha256(canonical(self.data.get('terminal'))).hexdigest(),
            modelOperation=self.data.get('modelOriginal',{}).get('operationRef'))

    def native_validation_pending(self):
        guarded=(self.journal.protocol in PHASE_PROTOCOLS or self.data.get('earlyCandidateAttempted'))
        return bool(guarded and (self.data.get('recoveryCandidatePendingValidation')
            or not self.data.get('terminal') or self.data.get('nativeResultValidation')!=self._validation_identity()))

    def accept(self):
        if (self.journal.protocol in PHASE_PROTOCOLS or self.data.get('earlyCandidateAttempted')):
            if self.native_validation_pending() or self.phase!='DONE':
                raise RuntimeError('NATIVE_ORIGINAL_RESULT_VALIDATION_PENDING')
        return super().accept()

    def _recovery_candidate(self):
        plan=self.data.get('sourceFirstCandidate')
        if plan is None:return None
        if plan['requestId']!=self.request_id('candidate') or plan['round']!=self.data['step']['round']:
            raise RuntimeError('STANDING_ORIGINAL_CANDIDATE_CONFLICT')
        original=self.rpc('runner','request',dict(request=plan['requestId']))
        if original is None:return None
        command=original.get('command',{});receipt=original.get('result',{})
        payload=command.get('payload',{})
        if (command.get('requestId')!=plan['requestId'] or command.get('targetRef')!=self.work
                or command.get('payloadType')!='RiskReview' or command.get('extensionId')!='risk-s1-1'
                or payload.get('operation')!='Candidate' or payload.get('round')!=plan['round']
                or payload.get('report')!=plan['report'] or receipt.get('requestId')!=plan['requestId']):
            raise RuntimeError('STANDING_ORIGINAL_CANDIDATE_CONFLICT')
        if receipt.get('status')!='COMMITTED':return None
        if receipt.get('result',{}).get('reportDigest')!=sha256(canonical(plan['report'])).hexdigest():
            raise RuntimeError('STANDING_ORIGINAL_CANDIDATE_CONFLICT')
        return receipt

    def _current_native_running(self):
        binding=self.data['run']['binding']
        if self.rpc('operator','domain')['mode']!='SERVING':return False
        head=self.rpc('supervisor','binding',dict(binding=binding))
        return (head['admission']=='ACTIVE' and head['desiredMode']=='RUN'
            and self.rpc('supervisor','run',dict(binding=binding)).get('observation')=='RUNNING')

    def candidate_review_ready(self):
        if self.native_validation_pending():
            return (self.phase in ('EVENTS','MODEL_ADMIT','MODEL','ADOPT')
                and self._recovery_candidate() is not None and self._current_native_running())
        candidate=self.receipt('runner','candidate')
        return self.phase in ('CLEANUP','DONE') and candidate is not None and candidate.get('status')=='COMMITTED'

    def propose_original_candidate(self,inventory_db):
        """Publish the known original only after the actual successor handshake.

        This never grants acceptance: the SDK must replay and finish the same
        report and its physical capsule must subsequently close normally.
        """
        data=self.data;cached=data.get('recoveryModel');original=data.get('modelOriginal')
        if data.get('earlyCandidateAttempted') or not cached or not original:return False
        if cached.get('state')!='DONE' or cached.get('sendAllowed') is not False:return False
        run=data['run'];mapping=run.get('hostedMapping',{});old=cached.get('bindingRef')
        if (mapping.get('operationContract')!='native.model.1' or not old
                or old.get('objectId')==run['binding']):return False
        known=self.read_original_model(dict(data['step'],binding=old['objectId'],kind='MODEL'))
        if not known or known.get('state')!='DONE' or known.get('sendAllowed') is not False:return False
        if any(known.get(key)!=original.get(key) or cached.get(key)!=known.get(key)
               for key in ('operationRef','logicalOccurrenceRef','fingerprint')):
            raise RuntimeError('SERVICES_RECOVERY_ORIGINAL_MODEL_CONFLICT')
        source=known.get('modelSourceRequest',{});response=known.get('result',{})
        if (known.get('bindingRef')!=old or response!=cached.get('result')
                or source!=cached.get('modelSourceRequest') or source.get('workRef')!=self.work
                or source.get('bindingRef')!=old or source.get('operationRef')!=original['operationRef']
                or source.get('fingerprint')!=original['fingerprint']
                or not isinstance(source.get('providerRequestId'),str) or not source['providerRequestId']
                or source.get('modelRef')!=dict(self.work,objectId=mapping.get('endpoint'))
                or not isinstance(response.get('content'),str) or response.get('tool_calls')!=[]):
            raise RuntimeError('SERVICES_RECOVERY_ORIGINAL_MODEL_CONFLICT')
        report=json.loads(response['content'])
        if not isinstance(report,dict):raise RuntimeError('SERVICES_RECOVERY_ORIGINAL_MODEL_CONFLICT')
        if not self._current_native_running():return False
        after=dict(data,earlyCandidateAttempted=True,recoveryCandidatePendingValidation=True,
            sourceFirstCandidate=dict(requestId=self.request_id('candidate'),round=data['step']['round'],
                report=report,sourceDigest=sha256(canonical(source)).hexdigest(),
                responseDigest=sha256(canonical(response)).hexdigest()))
        self.journal.promote_source_first(self.phase,data,after);self.data=after
        candidate=self.adopt_model(data['step'],response,report,inventory_db,
            review_reserved=data.get('recoveryReviewReserved',not data.get('continued',False)))
        self.save(self.phase,candidate=candidate)
        return True

    def refresh_rejected_initial_inventory(self,phase,fact):
        """A new current fact is a new opportunity only after B refutes the old one."""
        history=self.data.get('initialInventoryRejections',[])
        if self.data.get('run') or len(history)>=3:return False
        request=self.request_id(phase)
        original=self.rpc('source','request',dict(request=request))
        if not isinstance(original,dict):return False
        command=original.get('command',{});receipt=original.get('result',{});error=receipt.get('error',{})
        expected=dict(operation='Inventory',event=fact['eventId'],version=fact['sourceVersion'],quantity=fact['onHand'])
        if (command.get('requestId')!=request or command.get('targetRef')!=self.work
                or command.get('payloadType')!='RiskReview' or command.get('extensionId')!='risk-s1-1' or command.get('payload')!=expected
                or receipt.get('requestId')!=request or receipt.get('status')!='REJECTED' or receipt.get('resultingVersions')!={}
                or error.get('code')!='DEPENDENCY_STALE' or error.get('durableAdmission') is not True):return False
        current=self.source_fact()
        if not isinstance(current,dict):return False
        try:
            if int(current['sourceVersion'])<=int(fact['sourceVersion']):return False
            if not isinstance(current['eventId'],str) or not isinstance(current['onHand'],str):return False
        except (KeyError,TypeError,ValueError):return False
        retained=list(history)+[dict(phase=phase,fact=fact,original=original)]
        next_phase='initial-inventory-current-'+sha256(canonical([self.work,request,current])).hexdigest()
        # Both the rejection and the exact fresh packet inputs are durable
        # before the next owner visit. No UNKNOWN command is reissued, and no
        # existing SDK, Work deadline or allocation is changed.
        self.save('INVENTORY',initialFact=current,initialInventoryPhase=next_phase,initialInventoryRejections=retained)
        return True

    def pre_begin_step(self,model,inventory_db):
        """Reuse the same preparation guards; no activation, claim or SDK start."""
        stage=self.phase.removeprefix('PRE_BEGIN_')
        if stage not in ('CONTEXT','HOSTED_PREPARE','PREPARE','PREPARED','CONFIRM'):
            raise RuntimeError('STANDING_PRE_BEGIN_PHASE')
        view=copy(self);view.phase=stage
        def save(next_phase,**fields):
            if next_phase=='ACTIVATE':self.save('BEGIN',preBeginPrepared=True,**fields)
            else:self.save('PRE_BEGIN_'+next_phase,**fields)
        view.save=save
        if stage=='PREPARED':
            from initial_prepare_recovery import begin
            view._recover_initial_prepare=lambda receipt:begin(self,receipt)
        return view.native_step(model,inventory_db)

    def advance_one(self,model,inventory_db):
        # DONE already records the physical cleanup and slot release. Re-read
        # the authorized original receipt, without re-entering cleanup or
        # rewriting the terminal journal on every owner traversal.
        if self.phase=='DONE':
            if self.native_validation_pending():
                raise RuntimeError('NATIVE_ORIGINAL_RESULT_VALIDATION_PENDING')
            return self.receipt('runner','candidate')
        from services_recovery import expire_standing_asset
        if self.phase in ('ASSET_EXPIRE','ASSET_CLOSE_BEGIN','ASSET_CLOSE_FINALIZE','ASSET_RETURN','ASSET_DISPOSED'):
            return expire_standing_asset(self)
        if self.requires_prompt and self.phase in ('ENROLL','REGISTER','INVENTORY','BIND','ASSET_READY'):
            wait=self.rpc('operator','standing-asset-wait',dict(work=self.name))
            if wait.get('state')=='EXPIRED':
                self.save('ASSET_EXPIRE',expiredAssetWait=wait);return None
        from services_recovery import lost_standing_worker,recover_standing
        if self.phase.startswith('RECOVERY_'):
            return recover_standing(self,model)
        if lost_standing_worker(self):
            self.save('RECOVERY_SETTLE',interruptedPhase=self.phase);return None
        trial=getattr(self.runtime,'services_settings',{}).get('trial_plan',{})
        if self.phase=='ENROLL' and trial.get('cohortSize') and not trial.get('cohortReady'):
            # Independent evaluation routing is a required input, not a permit
            # to create/renew a risk Wait before its paired case is available.
            return None
        if self.phase in ('CONTROL_EXIT','WAIT_REPLACEMENT','CONTINUE_PREPARE','CONTINUE_COMMIT'):
            return self.control_step(model,inventory_db)
        candidate=self.receipt('runner','candidate')
        if candidate is not None and self.phase not in ('CLEANUP','ADOPTED') and not self.native_validation_pending():
            run=self.data.get('run')
            if run and self.rpc('supervisor','run',dict(binding=run['binding']))['slotState']!='RELEASED':
                self.save('CLEANUP',candidate=candidate);return None
            self.save('DONE');return candidate
        mode=self.rpc('operator','domain')['mode']
        if self.phase in ('DONE','CLEANUP') and self.native_validation_pending():
            raise RuntimeError('NATIVE_ORIGINAL_RESULT_VALIDATION_PENDING')
        if self.phase=='DONE':return candidate
        if self.phase=='CLEANUP':return self.native_step(model,inventory_db)
        if self.phase.startswith('INITIAL_PREPARE_'):
            if mode not in ('SERVING','RECOVERY_ONLY'):return None
            if mode=='RECOVERY_ONLY' and self.phase not in ('INITIAL_PREPARE_FENCE','INITIAL_PREPARE_OBSERVE'):return None
            from initial_prepare_recovery import advance
            return advance(self)
        if mode=='RECOVERY_ONLY' and self.phase=='PRE_BEGIN_PREPARED':
            receipt=self.runtime.supervisor.poll_prepare(self.data['run']['prepare'])
            if receipt['state'] in TERMINAL:
                from initial_prepare_recovery import begin
                return begin(self,receipt)
            return None
        if mode!='SERVING':return None
        if self.phase.startswith('PRE_BEGIN_'):return self.pre_begin_step(model,inventory_db)
        run=self.data.get('run',{})
        if run.get('dispatch') and self.phase not in ('CLEANUP','DONE'):
            binding=self.rpc('supervisor','binding',dict(binding=run['binding']))
            adoption=self.data.get('promptAdoption')
            asset_stale=False
            if adoption is not None and adoption.get('releaseRevision') is not None:
                current=self.rpc('operator','asset-release-head')
                asset_stale=current['state']!='ACTIVE' or current['releaseRevision']!=adoption['releaseRevision']
            if binding['desiredMode']=='STOP' or asset_stale:
                self.runtime.supervisor.stop(run['prepare'],'standing-controlled-'+run['dispatch'])
                self.save('CONTROL_EXIT',interruptedPhase=self.phase);return None
        if self.phase=='ENROLL':
            self.receive();self.save('REGISTER')
        elif self.phase=='REGISTER':
            if trial.get('releaseMode'):self.enroll_release()
            self.rpc('operator','hosted-enroll',dict(work=self.name));self.save('INVENTORY')
        elif self.phase=='INVENTORY':
            inventory_phase=self.data.get('initialInventoryPhase','initial-inventory')
            fact=self.data.get('initialFact')
            if fact is None:
                if self.receipt('source',inventory_phase) is not None:raise RuntimeError('SERVICES_ORIGINAL_INITIAL_FACT_REQUIRED')
                fact=self.source_fact()
                if fact is not None:self.save('INVENTORY',initialFact=fact)
            if fact is not None:
                try:self.inventory(inventory_phase,fact)
                except RuntimeError:
                    if self.refresh_rejected_initial_inventory(inventory_phase,fact):return None
                    raise
                required=trial.get('caseInput') if self.name in trial.get('workArms',{}) else None
                if required is not None:self.minimum=max(self.minimum,int(required['sourceVersion']))
                self.save('BIND' if self.requires_prompt else 'WAIT',fact=fact,minimum=self.minimum)
        elif self.phase=='WAIT':
            self.risk('coordinator','wait','Wait',epoch=self.lease(),minVersion=str(self.minimum));self.save('SUPPLEMENT')
        elif self.phase=='SUPPLEMENT':
            head=self.head()
            if head['needsScan']:self.risk('coordinator','scan-'+head['riskRevision'],'Scan');return None
            if head['wait']['state']=='WAITING':
                fact=self.source_fact()
                if fact is not None and int(fact['sourceVersion'])>=self.minimum:
                    self.inventory('supplement',fact);self.save('SUPPLEMENT',fact=fact)
                return None
            if head['wait']['state'] in ('READY','CONSUMED'):
                self.save('BIND',round=head['wait']['resume_round'])
        elif self.phase=='ASSET_READY':
            if self.requires_prompt and self.rpc('operator','standing-asset-wait',dict(work=self.name))['state']!='CONSUMED':return None
            if self.requires_prompt and not self.prompt_wait_ready():return None
            if self.requires_prompt and self.receipt('coordinator','wait') is None:
                self.save('WAIT');return None
            data=self.data;commands=getattr(self.runtime,'services_commands',None)
            fresh=(data.get('run') and data.get('round') and not data.get('continued')
                and not data.get('step') and not data.get('recoveryModel') and not data.get('earlyCandidateAttempted'))
            if fresh and self.receipt('coordinator','begin') is None and (
                    commands is None or commands.original('coordinator',self.request_id('begin')) is None):
                after=dict(data,preBeginPreparation=True)
                self.journal.promote_pre_begin(self.phase,data,after);self.data=after
                self.phase='PRE_BEGIN_CONTEXT';return None
            self.save('BEGIN')
        elif self.phase=='BEGIN':
            self.risk('coordinator','begin','Begin',epoch=self.lease(),round=self.data['round']);self.save('DISPATCH')
        elif self.phase=='DISPATCH':
            step=dict(round=self.data['round'],ordinal='0')
            dispatched=self.risk('coordinator','model-dispatch','Dispatch',epoch=self.lease(),lane='Model',reserved=False,**step)
            step['dispatch']=dispatched['result']['dispatch']
            next_phase='CONTINUE_PREPARE' if self.data.get('continued') and not self.data.get('run') else (
                'ACTIVATE' if self.data.get('preBeginPrepared') else 'CONTEXT')
            self.save(next_phase,step=step)
        elif self.phase=='BIND':
            if self.data.get('continued'):
                self.save('ASSET_READY');return None
            bound=self.receipt('operator','bind')
            if bound is None:
                payload=dict(workRef=self.work,runId=self.request_id('run'),deploymentRef=self.runtime.profile['deploymentRef'],
                    scope=dict(allowedRefs=[],purposes=[self.runtime.purpose]),capabilityRequirements=[],executionIntent=dict(kind='START'))
                command=wire(self.request_id('bind'),'BindRun',payload,self.versions(work=(self.name,0),contract=(self.admission['contractRef']['objectId'],0)),self.runtime.deadline)
                bound=self.committed(self.rpc('operator','submit',dict(command=command,hostedSelection=self.selection)))
            result=bound['result'];self.save('ASSET_READY',run=dict(binding=result['bindingRef']['objectId'],prepare=result['prepareDispatchId']))
        else:return self.native_step(model,inventory_db)
        return None

    def prompt_wait_ready(self):
        """Wait for the asset owner's exact original receipt before Begin.

        The journal is a scheduling gate; B's matching terminal receipt and
        original consumed Wait remain the authority for the asset binding.
        """
        path=self.runtime.kernel.root/'services'/('prompt-wait-'+sha256(canonical(self.mandate)).hexdigest()+'.db')
        if not path.is_file():return False
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute("SELECT request_id,receipt FROM intents WHERE work=? AND state='COMMITTED'",(self.name,)).fetchone()
        if row is None:return False
        original=self.rpc('operator','request',dict(request=row[0]))
        if original is None:return False
        receipt=json.loads(row[1])
        if original['result']!=receipt or receipt['status']!='COMMITTED':raise RuntimeError('STANDING_ASSET_ORIGINAL_RECEIPT_CHANGED')
        return True

    def native_step(self,model,inventory_db):
        runtime=self.runtime;sv=runtime.supervisor;run=self.data['run'];phase=self.phase
        if phase=='CONTEXT':
            if self.requires_prompt and self.rpc('operator','standing-asset-wait',dict(work=self.name))['state']!='CONSUMED':return None
            if not run.get('manifest'):run['manifest']=runtime.context()
            self.save('HOSTED_PREPARE',run=run)
        elif phase=='HOSTED_PREPARE':
            self.rpc('supervisor','hosted-prepare',dict(binding=run['binding'],dispatch=run['prepare']))
            prepared=dict(binding=run['binding'],manifest=run['manifest'],adapter=str(sv.adapter))
            self.save('PREPARE',preparedInput=prepared)
        elif phase=='PREPARE':
            sv.begin_prepare(run['prepare'],self.data['preparedInput'],runtime.kernel.database);self.save('PREPARED')
        elif phase=='PREPARED':
            receipt=sv.poll_prepare(run['prepare'])
            if receipt['state'] in TERMINAL:
                recover=getattr(self,'_recover_initial_prepare',None)
                if callable(recover):return recover(receipt)
                raise RuntimeError('PREPARE_ORIGINAL_NOT_READY:'+str(receipt))
            if receipt['state']!='PREPARED':return None
            if receipt['probe']['authorityError']!=5:raise RuntimeError('AUTHORITY_NOT_PRIVATE')
            rid='environment-'+run['binding']
            environment={rid:dict(bindingId=run['binding'],prepareDispatchId=run['prepare'],environmentId='appcontainer-'+run['binding'],profile='DEV_SYNTHETIC',notAfter=runtime.deadline)}
            runtime.environment=environment;self.save('CONFIRM',environment=environment,environmentId=rid)
        elif phase=='CONFIRM':
            rid=self.data['environmentId'];q=runtime.qualification
            attestation=dict(profileRef=runtime.profile['profileRef'],receiptRef=ref(rid),coverageClass='HOSTED_OS',qualificationKey=q['key'],environmentDigest=q['environmentDigest'],policyDigest=q['policyDigest'])
            witnesses=dict(environment=runtime.environment,**{'engine-attestations':{'environment:'+run['binding']:attestation}})
            if self.data.get('continued'):
                from purchase_start_reconciliation import record_prepare_projection,submit_reference_phase
                record_prepare_projection(runtime,self.data['preparedInput'],run['prepare'],rid)
                confirmed=submit_reference_phase(runtime,run['binding'],'ConfirmEnvironment',witnesses)
            else:
                confirmed=runtime.command('supervisor','confirm-'+run['binding'],'ConfirmEnvironment',dict(bindingRef=ref(run['binding']),appliedReceiptRef=ref(rid)),dict(binding=(run['binding'],0)),witnesses)
            self.save('ACTIVATE',confirmation=confirmed)
        elif phase=='ACTIVATE':
            if self.data.get('continued'):
                from purchase_start_reconciliation import submit_reference_phase
                activated=submit_reference_phase(runtime,run['binding'],'ActivateBinding',dict(environment=runtime.environment))
            else:
                activated=runtime.command('supervisor','activate-'+run['binding'],'ActivateBinding',dict(bindingRef=ref(run['binding']),confirmationRef=self.data['confirmation']['confirmationRef']),dict(binding=(run['binding'],1)),dict(environment=runtime.environment))
            run.update(dispatch=activated['startDispatchId'],adapterProofRef=self.selection['proofRef'],adapterProofDigest=self.selection['proofDigest'],hostedMapping=self.selection['mapping'])
            fact=self.data['fact'];boot=self.data.get('recoveryBoot') or dict(task='Assess the supplier inventory against demand 15 using this adopted observation: '+canonical(fact).decode(),riskModelStep=self.data['step'])
            self.save('PROMPT',run=run,boot=boot)
        elif phase=='PROMPT':
            self.lease()
            trial=getattr(runtime,'services_settings',{}).get('trial_plan',{})
            arm=trial.get('workArms',{}).get(self.name)
            release_mode=getattr(runtime,'services_settings',{}).get('trial_plan',{}).get('releaseMode',False)
            if not self.data.get('recoveryOriginalBinding') and (self.requires_prompt or arm is not None or release_mode):
                body=dict(bindingRef=ref(run['binding']),contextManifestRef=run['manifest']['manifestRef'],**self.data['step'])
                if arm is not None:body.update(evaluationPlanRef=trial['evaluationPlanRef'],caseDigest=trial['caseDigest'],arm=arm)
                else:
                    self.enroll_release()
                    body['releaseRef']=self.rpc('operator','asset-release-head')['releaseRef']
                adopted=self.asset('prompt-render',body);self.data['boot']['task']=adopted['task'];self.save('CLAIM',promptAdoption=adopted)
            else:self.save('CLAIM')
        elif phase=='CLAIM':
            args=dict(binding=run['binding'],dispatch=run['dispatch'],manifest=run['manifest']['manifestRef']['objectId'],
                configuration=dict(boot=self.data['boot'],qualificationKey=runtime.capabilities['qualificationKey'],adapterProofRef=run['adapterProofRef'],adapterProofDigest=run['adapterProofDigest']))
            claim=self.rpc('supervisor','claim',args,dict(environment=runtime.environment,artifacts=runtime.witnesses()))
            if not claim['newStartAllowed']:raise RuntimeError('STANDING_ORIGINAL_START_UNKNOWN')
            self.save('START',claim=claim)
        elif phase=='START':
            until=datetime.fromisoformat(runtime.deadline.replace('Z','+00:00'))
            remaining=max(0,(until-datetime.now(timezone.utc)).total_seconds())
            def recheck():return self.rpc('supervisor','recheck',dict(binding=run['binding'],dispatch=run['dispatch']),dict(environment=runtime.environment,artifacts=runtime.witnesses())) is True
            from start_guard import bind as bind_start_guard
            bind_start_guard(recheck,runtime.kernel,run,dict(environment=runtime.environment,artifacts=runtime.witnesses()),self.data['boot'])
            sv.begin_start(run['prepare'],self.data['boot'],recheck,run['dispatch'],adapter_binding=ref(run['binding']),adapter_profile=runtime.profile['profileRef'],
                adapter_context=dict(contextManifestRef=run['manifest']['manifestRef'],contextEpoch=run['manifest']['value'].get('contextEpoch','0')),adapter_deadline=time.monotonic()+remaining)
            self.save('STARTED')
        elif phase=='STARTED':
            created=sv.poll_start(run['prepare'])
            if created['state'] in TERMINAL:raise RuntimeError('STANDING_ORIGINAL_START_FAILED:'+str(created))
            if not created.get('handshakeReady'):return None
            runtime.observation(run,created,'RUNNING')
            def project():return self.rpc('supervisor','adapter-project',dict(binding=run['binding'],dispatch=run['dispatch']),dict(environment=runtime.environment,artifacts=runtime.witnesses()),timeout=2) is True
            sv.authorize_projection(run['prepare'],project);self.save('EVENTS')
        elif phase=='EVENTS':
            if self.propose_original_candidate(inventory_db):return None
            event=sv.poll_event(run['prepare'])
            if event is None:raise RuntimeError('NO_NATIVE_TERMINAL')
            if event['event']=='pending':return None
            if event['event']=='adapter-request' and event['operation']=='RiskModel':
                self.save('MODEL_ADMIT',modelEvent=event)
            elif event['event'] in ('request','adapter-request'):
                def no_model(*args):raise RuntimeError('STANDING_PHASED_MODEL_SCOPE')
                sv.respond(run['prepare'],runtime.adapter_reply(run,event,no_model))
            else:
                runtime.events.append(event)
                if event['event']=='native-loaded':
                    self.save('EVENTS',nativeEvents=[*self.data.get('nativeEvents',[]),event])
                if event['event']=='worker-error':raise RuntimeError('NATIVE:'+event['error'])
                if event['event']=='finished':self.save('ADOPT',terminal=event)
        elif phase=='MODEL_ADMIT':
            # Take/Inspect the existing coordinator lease when it has expired.
            # This changes no Work/round deadline or original model identity.
            recovered=self.data.get('recoveryModel')
            if not (recovered and recovered.get('state')=='DONE' and recovered.get('sendAllowed') is False):self.lease()
            self.begin_model(self.data['modelEvent'],model)
        elif phase=='MODEL':
            if not hasattr(runtime,'standing_io'):
                runtime.standing_io=OriginalIoPump(runtime.root/'standing-io.db',model_exchange(model))
            io=runtime.standing_io;observed=io.poll(self.data['ioOperation'])
            if observed['state']!='READY_IO':
                if observed['state']=='UNKNOWN':raise RuntimeError('STANDING_ORIGINAL_PROVIDER_UNKNOWN')
                return None
            response=json.loads(observed['reply']);original=self.data['modelOriginal'];event=self.data['modelEvent']
            runtime.finish(original['operationRef']['objectId'],original,response,True)
            sv.respond(run['prepare'],dict(call=event['call'],status='COMMITTED',result=response,originalRef=original['logicalOccurrenceRef']))
            runtime.operations.append(dict(binding=run['binding'],call=event['call'],kind='MODEL',operationRef=original['operationRef'],input=self.data['step']))
            self.save('EVENTS')
        elif phase=='ADOPT':
            outcome=self.data.get('recoveryModel') or self.read_original_model(dict(self.data['step'],binding=run['binding'],kind='MODEL'))
            if outcome is None or outcome['state']!='DONE' or outcome['sendAllowed']:raise RuntimeError('STANDING_ORIGINAL_MODEL_PENDING')
            response=outcome['result'];report=json.loads(response['content'])
            if json.loads(self.data['terminal']['result'])!=report:raise RuntimeError('STANDING_NATIVE_RESULT_MISMATCH')
            plan=self.data.get('sourceFirstCandidate')
            if self.data.get('earlyCandidateAttempted') and (not plan or plan['report']!=report
                    or plan['responseDigest']!=sha256(canonical(response)).hexdigest()
                    or plan['sourceDigest']!=sha256(canonical(outcome.get('modelSourceRequest'))).hexdigest()):
                raise RuntimeError('STANDING_ORIGINAL_CANDIDATE_CONFLICT')
            candidate=self._recovery_candidate()
            if candidate is None:
                candidate=self.adopt_model(self.data['step'],response,report,inventory_db,review_reserved=self.data.get('recoveryReviewReserved',not self.data.get('continued',False)))
            self.save('CLEANUP',candidate=candidate,recoveryCandidatePendingValidation=False,
                nativeResultValidation=self._validation_identity())
        elif phase=='CLEANUP':
            receipt=sv.observe(run['prepare']);process=sv.processes.get(run['prepare'])
            if not (receipt.get('state') in TERMINAL and receipt.get('jobZeroActive') and receipt.get('cleanupComplete') and receipt.get('activeProcesses')==0):return None
            if process is not None and process.poll() is None:return None
            if receipt['exitCode']!=0:raise RuntimeError('NATIVE_EXIT_NOT_CLEAN:'+str(receipt))
            snapshot=runtime.observation(run,receipt,'EXITED','FINISHED')
            if snapshot['slotState']!='RELEASED':raise RuntimeError('SLOT_NOT_RELEASED')
            sv.release_completed(run['prepare']);self.save('DONE');return self.data['candidate']
        return None

    def asset(self,phase,payload):
        original=self.receipt('operator',phase)
        if original is not None:return original['result']
        journal=getattr(self.runtime,'services_commands',None)
        packet=journal.original('operator',self.request_id(phase)) if journal is not None else None
        if packet is not None:
            command=packet['args']['command']
            if (command.get('requestId')!=self.request_id(phase) or command.get('payloadType')!='BindWorkAsset'
                    or command.get('extensionId')!='v40-asset-1' or command.get('targetRef')!=self.work):
                raise RuntimeError('SERVICES_PROMPT_ORIGINAL_SCOPE')
            return self.committed(self.rpc('operator','submit',packet['args'],packet['witnesses']))['result']
        head=self.rpc('operator','context-control-head',dict(work=self.name))
        if phase=='prompt-render':
            self.lease()
        command=extension_wire(self.request_id(phase),'BindWorkAsset','v40-asset-1',self.work,payload,
            self.versions(work=(self.name,head['workRevision'])),self.runtime.deadline)
        return self.committed(self.rpc('operator','submit',dict(command=command)))['result']

    def enroll_release(self):
        if self.requires_prompt or self.receipt('operator','release-enroll') is not None:return
        head=self.rpc('operator','context-control-head',dict(work=self.name))
        command=extension_wire(self.request_id('release-enroll'),'EnrollPromptReleaseWork','v40-asset-1',self.work,dict(scopeRef=ref('risk-prompt-development/1')),
            self.versions(work=(self.name,head['workRevision'])),self.runtime.deadline)
        self.committed(self.rpc('operator','submit',dict(command=command)))

    def control_step(self,model,inventory_db):
        runtime=self.runtime;run=self.data.get('run');sv=runtime.supervisor
        if self.phase=='CONTROL_EXIT':
            original=self.data.get('modelOriginal')
            if original is not None and not self.data.get('controlledOriginal'):
                if not hasattr(runtime,'standing_io'):
                    runtime.standing_io=OriginalIoPump(runtime.root/'standing-io.db',model_exchange(model))
                observed=runtime.standing_io.poll(self.data['ioOperation'])
                if observed['state']!='READY_IO':return None
                response=json.loads(observed['reply']);runtime.finish(original['operationRef']['objectId'],original,response,True)
                try:self.adopt_model(self.data['step'],response,json.loads(response['content']),inventory_db)
                except RuntimeError as error:
                    receipt=error.args[0]
                    if not isinstance(receipt,dict) or receipt.get('status')!='REJECTED' or receipt.get('error',{}).get('code') not in ('DEPENDENCY_STALE','CONTEXT_REVOKED'):raise
                    self.data['controlledRejection']=receipt
                self.save('CONTROL_EXIT',controlledOriginal=response)
            receipt=sv.observe(run['prepare']);process=sv.processes.get(run['prepare'])
            if not (receipt.get('state') in TERMINAL and receipt.get('jobZeroActive') and receipt.get('cleanupComplete') and receipt.get('activeProcesses')==0):return None
            if process is not None and process.poll() is None:return None
            snapshot=runtime.observation(run,receipt,'EXITED')
            if snapshot['slotState']!='RELEASED':return None
            sv.release_completed(run['prepare']);self.save('WAIT_REPLACEMENT',controlledExit=receipt,oldBinding=run['binding'])
        elif self.phase=='WAIT_REPLACEMENT':
            head=self.rpc('operator','asset-release-head')
            adoption=self.data.get('promptAdoption',{})
            if head['state']=='ACTIVE' and int(head['releaseRevision'])>int(adoption.get('releaseRevision',head['releaseRevision'])) and head['versionRef']==ref('risk-review-prompt-p1'):
                self.journal.archive(self.data['oldBinding'],self.data)
                self.data=dict(requestPrefix='replacement-1-',continued=True,minimum=int(self.source_fact()['sourceVersion'])+1,
                    predecessor=self.data['oldBinding'],replacementHead=head)
                self.minimum=self.data['minimum'];self.save('WAIT')
        elif self.phase=='CONTINUE_PREPARE':
            runtime.continuation_contract_ref=self.admission['contractRef']
            prepared=runtime.prepare_continuation(self.data['predecessor'],self.request_id('replacement-continue'),selection=self.selection)
            self.save('CONTINUE_COMMIT',continuation=prepared)
        elif self.phase=='CONTINUE_COMMIT':
            prepared=self.data['continuation'];target=self.request_id('replacement-run')
            committed=runtime.commit_continuation(prepared,target)
            self.save('CONTEXT',run=dict(binding=committed['newBindingRef']['objectId'],prepare=committed['prepareDispatchId'],manifest=prepared['context']),continuationCommit=committed)
        return None

    def begin_model(self,event,model):
        run=self.data['run'];runtime=self.runtime;request=event['request']
        recovered=self.data.get('recoveryModel')
        if recovered is not None:
            from services_recovery import recovered_request_projection
            projection=recovered_request_projection(self.data['recoveryModelRequest'],request)
            from hosted_risk_recovery import recovered_model_reply
            observed=self.rpc('broker','occurrence-original',dict(binding=run['binding'],occurrence=recovered['logicalOccurrenceRef']['objectId']),dict(artifacts=runtime.witnesses()))
            reply=recovered_model_reply(event['call'],dict(result=recovered['result'],originalRef=recovered['logicalOccurrenceRef']),observed)
            runtime.supervisor.respond(run['prepare'],reply);self.save('EVENTS',recoveryRequestProjection=projection);return
        if set(request)!= {'riskModelStep','parameters'} or request['riskModelStep']!=self.data['step'] or set(request['parameters'])!={'messages','tools'}:
            raise ValueError('ADAPTER_OPERATION_FIELDS')
        mapping=run['hostedMapping']
        if mapping.get('operationContract')!='native.model.1':raise ValueError('CAPABILITY_MAPPING_SCOPE')
        if not hasattr(runtime,'standing_io'):
            runtime.standing_io=OriginalIoPump(runtime.root/'standing-io.db',model_exchange(model))
        known=self.read_original_model(dict(self.data['step'],binding=run['binding'],kind='MODEL'))
        if known is None and not runtime.standing_io.can_admit():return
        parameters=request['parameters'];manifest=run['manifest']
        admitted=dict(parameters,artifacts=[entry['artifactRef'] for entry in manifest['value']['entries']],modelRef=ref(mapping['endpoint']),maxOutputTokens='2048',contextManifestRef=manifest['manifestRef'])
        original=self.rpc('broker','hosted-risk-inventory',dict(self.data['step'],binding=run['binding'],kind='MODEL',request=admitted),dict(environment=runtime.environment,artifacts=runtime.witnesses()))
        if not original['sendAllowed']:
            if original['state']!='DONE':raise RuntimeError('ORIGINAL_OPERATION_UNKNOWN_NO_RESEND')
            runtime.supervisor.respond(run['prepare'],dict(call=event['call'],status='COMMITTED',result=original['result'],originalRef=original['logicalOccurrenceRef']))
            self.save('EVENTS');return
        operation=sha256(canonical([self.message,original['operationRef']])).hexdigest()
        packet=canonical(dict(version='standing-original-io/1',messageId=self.message,workRef=self.work,operationId=operation,kind='PROVIDER',deadline=runtime.deadline,
            request=dict(parameters=parameters,modelSourceRequest=original.get('modelSourceRequest'))))
        self.save('MODEL',modelOriginal=original,modelEvent=event,ioOperation=operation)
        observed=runtime.standing_io.begin(packet)
        if observed['state'] in ('UNKNOWN','EXPIRED_NOT_SENT'):raise RuntimeError('STANDING_ORIGINAL_PROVIDER_UNKNOWN')
