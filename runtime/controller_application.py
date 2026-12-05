"""Durable R/P phase recovery; never recreate a send opportunity."""
from contextlib import closing
from datetime import datetime,timedelta,timezone
import hashlib,json,sqlite3
from pathlib import Path
from threading import RLock
from kernel_client import canonical,ref,wire,extension_wire

PHASES={'R':('R_ORIGINAL','R_SETTLED','R_QUALIFIED','R_BOOTSTRAP','R_RUNNING','R_RECONCILING','R5_PENDING','R_DELIVERY','R_ACCEPTED','R_HANDOFF','R_PURCHASE','R_COMPLETED','R_STOPPED'),
        'P':('P_ORIGINAL','P_OBSERVED','P_SETTLED','P_DELIVERY','P_COMPLETED')}

def scoped(root,path):
    value=Path(path).resolve()
    if not value.is_relative_to(Path(root).resolve()):raise RuntimeError('APPLICATION_PATH_SCOPE')
    return value

class PhaseJournal:
    def __init__(self,path,identity):
        self.path=Path(path);self.identity=identity
        with closing(sqlite3.connect(self.path)) as db,db:
            db.executescript('CREATE TABLE IF NOT EXISTS identity(body BLOB NOT NULL);'
                'CREATE TABLE IF NOT EXISTS phases(sequence INTEGER PRIMARY KEY,phase TEXT NOT NULL,body BLOB NOT NULL);')
            row=db.execute('SELECT body FROM identity').fetchone()
            if row is None:db.execute('INSERT INTO identity VALUES(?)',(canonical(identity),))
            elif json.loads(row[0])!=identity:raise RuntimeError('APPLICATION_IDENTITY_CONFLICT')
    def head(self):
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute('SELECT sequence,phase,body FROM phases ORDER BY sequence DESC LIMIT 1').fetchone()
        return None if row is None else dict(sequence=row[0],phase=row[1],data=json.loads(row[2]))
    def advance(self,phase,data):
        order=PHASES[self.identity['kind']]
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            old=db.execute('SELECT phase FROM phases ORDER BY sequence DESC LIMIT 1').fetchone()
            if phase not in order or (old and order.index(phase)<order.index(old[0])):raise RuntimeError('PHASE_ROLLBACK')
            db.execute('INSERT INTO phases(phase,body) VALUES(?,?)',(phase,canonical(data)))
        return self.head()

class PurchaseOriginal:
    def __init__(self,root,original,authority=None):
        self.d=scoped(root,original['d']);self.source=scoped(root,original['source']);self.original=original
        self.authority=None if authority is None else scoped(root,authority);self.provenance=None
    def observation(self):
        with closing(sqlite3.connect(self.d.as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute('SELECT observation_id,body FROM observation_spool WHERE tenant=? AND domain=? AND attempt_id=?',
                ('t','d',self.original['attempt'])).fetchone()
        if row is None:return self.readback()
        value=json.loads(row[1])
        if value['observationId']!=row[0]:raise RuntimeError('PURCHASE_ORIGINAL_CONFLICT')
        if value.get('rawResponse',{}).get('knowledge',value.get('knowledge')) in ('POSSIBLE','UNKNOWN'):
            return self.readback() or value
        return value

    def readback(self):
        """Read this local profile's original Source row; never issue another QUERY."""
        if self.authority is None:return None
        original=self.original
        with closing(sqlite3.connect(self.authority.as_uri()+'?mode=ro',uri=True)) as db:
            attempt=db.execute('SELECT action_id,purpose,mapped_digest,mapped_body FROM attempts WHERE tenant_id=? AND domain_id=? AND attempt_id=?',
                ('t','d',original['attempt'])).fetchone()
            action=db.execute('SELECT body FROM actions WHERE tenant_id=? AND domain_id=? AND action_id=?',('t','d',original['action'])).fetchone()
        if attempt is None or action is None or attempt[0]!=original['action']:raise RuntimeError('PURCHASE_READBACK_ORIGINAL')
        if attempt[1]!='QUERY':return None
        spec=json.loads(action[0]);mapping=json.loads(attempt[3])
        if spec['sourceAccountRef']['objectId']!=original['account']:raise RuntimeError('PURCHASE_READBACK_ACCOUNT')
        if hashlib.sha256(canonical(mapping)).hexdigest()!=attempt[2]:raise RuntimeError('PURCHASE_READBACK_MAPPING')
        anchors={item['dimension']:item['original'] for item in original['bills']}
        if anchors!={'PURCHASE':mapping['requestId'],'QUERY':mapping['queryOccurrence']}:raise RuntimeError('PURCHASE_READBACK_ANCHOR')
        with closing(sqlite3.connect(self.source.as_uri()+'?mode=ro',uri=True)) as db:
            query=db.execute('SELECT receipt FROM s2_queries WHERE occurrence=? AND request=?',(mapping['queryOccurrence'],mapping['requestId'])).fetchone()
            if query is None:return None
            receipt=json.loads(query[0])
            if receipt.get('state')!='COMMITTED':return None
            order=db.execute('SELECT amount FROM orders WHERE request_id=?',(mapping['requestId'],)).fetchone()
            executed=db.execute('SELECT receipt FROM requests WHERE request_id=?',(mapping['requestId'],)).fetchone()
        if (order is None or executed is None or json.loads(executed[0])!=receipt
                or order[0]!=receipt.get('amount') or order[0]!=spec['parameters']['totalMinor']):
            raise RuntimeError('PURCHASE_READBACK_RESULT')
        self.provenance=dict(kind='LOCAL_SOURCE_ORIGINAL_QUERY_READBACK',action=original['action'],attempt=original['attempt'],
            account=original['account'],requestId=mapping['requestId'],queryOccurrence=mapping['queryOccurrence'],
            mappedRequestDigest=attempt[2],source=str(self.source),receiptSha256=hashlib.sha256(canonical(receipt)).hexdigest())
        observation='source-readback:'+hashlib.sha256(canonical(self.provenance)).hexdigest()
        raw=dict(receipt,knowledge='CONFIRMED',businessKey=mapping['businessKey'],parametersDigest=hashlib.sha256(canonical(spec['parameters'])).hexdigest())
        return dict(observationId=observation,subjectId=original['action'],attemptId=original['attempt'],purpose='QUERY',mappedRequestDigest=attempt[2],rawResponse=raw)

    def bill(self,dimension,original):
        with closing(sqlite3.connect(self.source.as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute('SELECT body FROM s2_bills WHERE dimension=? AND original=?',(dimension,original)).fetchone()
        if row is None:return None
        value=json.loads(row[0])
        if value['dimension']!=dimension or value['original']!=original:raise RuntimeError('PURCHASE_BILL_CONFLICT')
        if value.get('final') is not True:return None
        return value

class InflightApplication:
    def __init__(self,manager,candidate,saved,lifecycle,components=None,exit_receipt=None):
        from hosted_risk_recovery import OriginalRpcJournal
        self.manager,self.candidate,self.saved,self.lifecycle=manager,candidate,saved,lifecycle
        self.spec=saved['application'];self.kind=self.spec['kind'];self.controller=None;self.inbox=None;self.stop=False
        self.lock=RLock()
        self.purchase_service=None
        if self.spec.get('purchaseProfile',{}).get('firstSendContinuation'):
            manager.first_send_recovery_state=dict(saved=saved,exitReceipt=exit_receipt)
        if self.spec.get('purchaseProfile',{}).get('nativeContinuation') is not None:
            manager.purchase_native_controller_state=dict(saved=saved,exitReceipt=exit_receipt)
            manager.purchase_native_components=components
        identity=dict(self.spec['identity'],original=self.spec.get('original'))
        if self.spec.get('purchaseProfile'):identity['purchaseProfile']=self.spec['purchaseProfile']
        self.phases=PhaseJournal(manager.root/'controller/application.db',identity)
        if self.phases.head() is None:self.phases.advance(self.kind+'_ORIGINAL',{})
        self.commands=OriginalRpcJournal(manager.root/'controller/application-commands.db',manager.kernel.rpc)
        if self.spec.get('qualification'):
            from controller_qualification import QualificationInbox
            self.inbox=QualificationInbox(manager,candidate,saved,components,exit_receipt,self.spec['qualification']['issuer'])
        self.status=dict(state='RECOVERING',phase=self.phases.head()['phase'])
    def advance(self,phase,data):
        value=self.phases.advance(phase,data);self.status=dict(state=phase,phase=phase,sequence=value['sequence'])
        self.lifecycle.advance(dict(self.spec,state='COMPLETED' if phase.endswith('COMPLETED') else 'IN_FLIGHT',phase=phase))
        return value
    def command(self,role,name,kind,payload,witnesses=None,*,extension=None,target='d',expected=None):
        key='command:'+role+':'+name
        if self.commands.known(key):receipt=self.commands.replay(key)
        else:
            domain=self.manager.kernel.rpc(role,'domain');versions=dict(domain=dict(ref=ref('d'),revision=domain['revision']))
            versions.update(expected or {})
            if extension:versions['work']=dict(ref=ref(target),revision=self.spec['workRevision'])
            deadline=self.spec['deadline']
            if kind in ('ObserveEffect','RecordUsage','ObserveRun'):
                deadline=(datetime.now(timezone.utc)+timedelta(seconds=10)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            command=(extension_wire(name,kind,extension,ref(target),payload,versions,deadline) if extension
                     else wire(name,kind,payload,versions,deadline))
            receipt=self.commands.rpc(role,'submit',dict(command=command),witnesses)
        if receipt['status']!='COMMITTED':raise RuntimeError('APPLICATION_COMMAND_REJECTED:'+str(receipt))
        return receipt['result']
    def tick(self):
        with self.lock:return self._tick()
    def _tick(self):
        phase=self.phases.head()['phase']
        if phase.endswith('COMPLETED'):self.status=dict(state=phase);return
        if phase=='R_PURCHASE':
            if self.wait_qualification():return
            if self.purchase_service is None:
                from purchase_service import PurchaseService
                self.purchase_service=PurchaseService(self.manager,self.spec['purchaseProfile'])
            self.status=self.purchase_service.tick()
            if self.status['state']=='P_COMPLETED':self.advance('R_COMPLETED',dict(purchase=self.status))
            return
        if self.kind=='P':
            if phase=='P_DELIVERY' and self.wait_qualification():return
            self.purchase(phase)
            if self.inbox and self.phases.head()['phase'] not in ('P_ORIGINAL','P_COMPLETED') and self.manager.kernel.rpc('operator','domain')['mode']=='RECOVERY_ONLY':
                proof=self.inbox.poll()
                if proof is None:self.status=dict(state='WAIT_QUALIFICATION',request=str(self.inbox.pending[0]/'request.json'));return
                head=self.phases.head();self.advance(head['phase'],dict(head['data'],qualification=proof))
            return
        if phase=='R_ORIGINAL':
            from controller_serving import ServingController
            self.controller=ServingController(self.manager,self.candidate,self.saved['hostConfig'],self.saved,{},None)
            if not self.controller.recover_original():self.status=dict(state='WAIT_ORIGINAL',phase=phase);return
            self.advance('R_SETTLED',{})
        if self.phases.head()['phase']=='R_BOOTSTRAP' and self.controller is None:
            from controller_serving import ServingController
            from controller_bootstrap import recover
            controller=ServingController(self.manager,self.candidate,self.saved['hostConfig'],self.saved,{},None)
            controller.commands=self.commands;controller.raw_rpc=self.manager.kernel.rpc
            self.manager.kernel.rpc=self.commands.rpc
            from controller_round import has_round
            if has_round(controller):
                key='command:coordinator:controller-begin-'+controller.intent.get('round')
                if self.commands.known(key) and self.commands.replay(key)['status']!='COMMITTED':raise RuntimeError('ROUND_BEGIN_RECEIPT_CONFLICT')
                self.advance('R_RUNNING',controller.intent.get('current'))
            else:recover(controller)
            self.controller=controller
        phase=self.phases.head()['phase']
        if phase in ('R_RUNNING','R_RECONCILING','R5_PENDING','R_DELIVERY','R_ACCEPTED','R_HANDOFF') and self.controller is None:
            from controller_serving import ServingController
            self.controller=ServingController(self.manager,self.candidate,self.saved['hostConfig'],self.saved,{},None)
            self.controller.commands=self.commands;self.controller.raw_rpc=self.manager.kernel.rpc
            self.manager.kernel.rpc=self.commands.rpc
        if phase in ('R_RUNNING','R_RECONCILING','R5_PENDING','R_DELIVERY','R_ACCEPTED','R_HANDOFF') and self.controller.service is None and not getattr(self,'round_ready',False):
            from controller_round import reconcile,resume
            self.controller.resume_begun=self.spec.get('resumeBegun',False)
            outcome,data=reconcile(self.controller)
            if outcome=='R_RESUME_REQUIRED':
                if self.wait_qualification():return
                resume(self.controller);self.round_ready=True
                self.controller.wait_verified()
                self.advance('R5_PENDING',data)
                return
            if outcome in ('R_RECONCILING','R_STOPPED'):
                if outcome=='R_RECONCILING' and phase not in ('R_RUNNING','R_RECONCILING'):
                    self.status=dict(state='WAIT_ORIGINAL_ROUND',phase=phase,data=data);return
                self.advance(outcome,data);return
            if phase in ('R_RUNNING','R_RECONCILING'):self.advance('R5_PENDING',data)
            self.round_ready=True
        if self.phases.head()['phase']=='R_STOPPED':self.status=dict(state='R_STOPPED',data=self.phases.head()['data']);return
        if self.inbox and self.manager.kernel.rpc('operator','domain')['mode']=='RECOVERY_ONLY':
            proof=self.inbox.poll()
            if proof is None:self.status=dict(state='WAIT_QUALIFICATION',request=str(self.inbox.pending[0]/'request.json'));return
            head=self.phases.head();phase=head['phase']
            self.advance('R_QUALIFIED' if phase in ('R_SETTLED','R_QUALIFIED') else phase,dict(head['data'],qualification=proof))
        phase=self.phases.head()['phase']
        if phase in ('R_QUALIFIED','R_BOOTSTRAP') and self.spec.get('continueRisk'):
            if self.controller is None:
                from controller_serving import ServingController
                self.controller=ServingController(self.manager,self.candidate,self.saved['hostConfig'],self.saved,{},None)
            self.controller.commands=self.commands;self.controller.raw_rpc=self.manager.kernel.rpc
            self.manager.kernel.rpc=self.commands.rpc
            self.advance('R_BOOTSTRAP',dict(generation=self.manager.kernel.rpc('operator','domain')['writerGeneration']))
            current=self.controller.start_fresh_round();self.advance('R_RUNNING',current)
            self.controller.wait_verified();self.advance('R5_PENDING',self.controller.current)
        phase=self.phases.head()['phase']
        if phase=='R_DELIVERY':
            if not self.controller.intent.get('delivery-authorized'):raise RuntimeError('DELIVERY_INTENT_REQUIRED')
            self.advance('R_ACCEPTED',self.controller.accept());phase='R_ACCEPTED'
        if phase=='R_ACCEPTED':
            self.advance('R_HANDOFF',self.controller.publish_handoff(self.spec.get('purchaseWork','p')));phase='R_HANDOFF'
        if phase=='R_HANDOFF':self.advance('R_PURCHASE' if self.spec.get('purchaseProfile') else 'R_COMPLETED',self.phases.head()['data'])
    def wait_qualification(self):
        domain=self.manager.kernel.rpc('operator','domain') if self.inbox else None
        native=getattr(getattr(self,'purchase_service',None),'native',None)
        if native is not None and domain is not None and native.owns_recovery_mode(domain):return False
        if self.inbox and domain['mode']=='RECOVERY_ONLY':
            proof=self.inbox.poll()
            if proof is None:self.status=dict(state='WAIT_QUALIFICATION',request=str(self.inbox.pending[0]/'request.json'));return True
            head=self.phases.head();self.advance(head['phase'],dict(head['data'],qualification=proof))
        return False
    def purchase(self,phase):
        original=self.spec['original'];reader=PurchaseOriginal(self.manager.root,original,authority=getattr(getattr(self.manager,'kernel',None),'database',None))
        owner='logical:'+self.spec['owner'];action=original['action']
        observation=reader.observation()
        if observation is None:
            self.original_bills(reader,owner,require_all=False)
            self.status=dict(state='WAIT_ORIGINAL',phase=phase);return
        if phase=='P_ORIGINAL':
            native=original.get('native')
            if native:
                receipt=json.loads(scoped(self.manager.root,native['receipt']).read_bytes())
                if not receipt.get('cleanupComplete') or not receipt.get('jobZeroActive') or receipt.get('activeProcesses')!=0:
                    self.status=dict(state='WAIT_ACTOR_EXIT');return
                binding=native['binding'];head=self.manager.kernel.rpc(owner,'binding',dict(binding=binding))
                if head['admission']!='RETIRED':
                    name='controller-p-exit-'+binding
                    if self.commands.known('command:'+owner+':'+name):self.commands.replay('command:'+owner+':'+name)
                    else:
                        run=self.manager.kernel.rpc(owner,'run',dict(binding=binding));profile=native['profile']
                        identity=dict(pid=str(receipt['pid']),creationTime=receipt['creationTime']);nref=ref('native-'+hashlib.sha256(canonical(identity)).hexdigest())
                        payload=dict(bindingRef=ref(binding),nativeRef=nref,observationId=name,sourceRevision=str(int(run['sourceRevision'])+1),observation='EXITED',exitEvidenceRef=ref('exit-'+nref['objectId']))
                        from hetero_managed import typed
                        witness=dict(payload=payload,nativeRef=nref,startDispatchId=native['dispatch'],processIdentity=identity,
                            engineBuild=profile['hostBuild'],jobZeroActive=True,cleanupComplete=True,inflightStartCleared=True,
                            engineNamespace=profile['engineNamespace'],profileDigest=typed('ENGINE_PROFILE',profile),deploymentRef=profile['deploymentRef'],
                            coverageClass='HOSTED_OS',runtimeInstance=binding,nativeSession='p3-original-query',nativeInvocation=nref['objectId'],sourceGeneration='1')
                        self.command(owner,name,'ObserveRun',payload,{'runs':{name:witness}})
            name='controller-p-original-'+original['attempt']
            if reader.provenance:name+='-'+hashlib.sha256(observation['observationId'].encode()).hexdigest()[:16]
            observed=self.command(owner,name,'ObserveEffect',
                dict(actionRef=ref(action),attemptRef=ref(original['attempt']),sourceObservationRef=ref(observation['observationId'])),
                {'source':{observation['observationId']:observation}})
            if observed.get('effectKnowledge')!='CONFIRMED':
                self.original_bills(reader,owner,require_all=False)
                self.status=dict(state='WAIT_ORIGINAL',phase=phase);return
            self.advance('P_OBSERVED',dict(observation=observation,sourceReadback=reader.provenance));phase='P_OBSERVED'
        if phase=='P_OBSERVED':
            if not self.original_bills(reader,owner,require_all=True):return
            self.advance('P_SETTLED',dict(action=action))
        if phase=='P_DELIVERY':
            if not self.phases.head()['data'].get('authorized'):raise RuntimeError('DELIVERY_INTENT_REQUIRED')
            question=self.command(owner,'controller-p-open-'+action,'PurchaseS2',dict(operation='OpenDelivery',actionRef=ref(action)),extension='purchase-s2-1',target='p')['question']
            acceptor='logical:'+self.spec['acceptor']
            self.command(acceptor,'controller-p-claim-'+action,'PurchaseS2',dict(operation='Claim',question=question),extension='purchase-s2-1',target='p')
            accepted=self.command(acceptor,'controller-p-accept-'+action,'PurchaseS2',dict(operation='Decide',question=question,decision='Accept'),extension='purchase-s2-1',target='p')
            self.advance('P_COMPLETED',dict(accepted=accepted))
        self.status=dict(state=self.phases.head()['phase'])
    def original_bills(self,reader,owner,*,require_all):
        """An incurred query fee is independent of an unknown purchase effect."""
        original=self.spec['original'];missing=None
        for item in original['bills']:
            if not require_all and item['dimension']!='QUERY':continue
            bill=reader.bill(item['dimension'],item['original'])
            if bill is None:missing=missing or item['dimension'];continue
            record=bill['recordId']
            usage=dict(meterAuthority=ref('s2-source-meter'),accountRef=ref(original['account']),resourceDimension=item['dimension'],
                unit=item['unit'],billableInvocationRef=ref(item['reservation']),streamId=item['original'],recordId=record,
                revision=bill['revision'],mode='CUMULATIVE',amount=bill['amount'],finalFlag=bill['final'],evidenceRef=ref(record))
            self.command(owner,'controller-p-bill-'+record,'RecordUsage',usage,{'meters':{record:usage}})
        if require_all and missing is not None:self.status=dict(state='WAIT_ORIGINAL_BILL',dimension=missing);return False
        return True
    def authorize_delivery(self):
        with self.lock:return self._authorize_delivery()
    def _authorize_delivery(self):
        phase=self.phases.head()['phase']
        if phase=='R_PURCHASE' and self.purchase_service is not None:return self.purchase_service.authorize_delivery()
        if self.kind=='P' and phase=='P_SETTLED':return self.advance('P_DELIVERY',dict(authorized=True))
        if self.kind=='R' and phase=='R5_PENDING':
            if self.controller is None:raise RuntimeError('R5_CONTROLLER_REQUIRED')
            self.controller.intent.put('delivery-authorized',True)
            return self.advance('R_DELIVERY',dict(authorized=True))
        raise RuntimeError('DELIVERY_NOT_READY')
    def close(self):
        self.stop=True
        if self.purchase_service is not None:self.purchase_service.close()
        if self.controller is not None:self.controller.close()
