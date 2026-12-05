"""ADR008 narrow original disposition Service and explicit runtime handoff.

Without attach_runtime this holds after H09. Existing B checks are authoritative:
legacy reference DEV evidence is not a Hosted/formal qualification. In particular
this cannot synthesize an old engine_binding_profiles row or a QUERY/Action.

Installer inputs are fixed in config: oldBinding, attempt, initialContinuation,
recoveryContinuation, targetRunId, AS profile, qualification, issuer/public key,
and predeclared proofSlots keyed by H08/RECOVERY. An optional formal statement
and formal_disposition slot registration must already come from the installer.
publish_artifact(name,value) must publish through the existing P owner artifact
RPC and return (descriptor,witness). Inbox signs the complete original request;
no key is held here. pending_registration() is an installer handoff, never a
permission to bypass controller_lifecycle's current scope-update guard.
"""
from contextlib import closing
from datetime import datetime,timedelta,timezone
from pathlib import Path
import hashlib,json,sqlite3
from kernel_client import canonical,extension_wire,ref
from controller_serving import ControllerIntent
from purchase_native_recovery import instant
from purchase_authority import write_new

OWNER='logical:purchase-owner'
H08='ORIGINAL_DISPOSITION_H08'
RECOVERY='ORIGINAL_DISPOSITION_RECOVERY'
LIVE='ORIGINAL_DISPOSITION_LIVE_SDK_EXIT'
EXTENSION='v40-original-disposition-1'
PURPOSE='synthetic-purchase-s2'
GUARANTEES=['contextFence','managedCut','originalResult','workContinuation']
def sha(value):return hashlib.sha256(canonical(value)).hexdigest()

def config_directory(config,key,default):
    name=config.get(key,default)
    if not isinstance(name,str) or not name or name in ('.','..') or any(c in name for c in '/\\:'):raise RuntimeError('P_DISPOSITION_DIRECTORY_SCOPE')
    return name

class PurchaseNativeContinuationService:
    def __init__(self,service,config,inbox,*,publish_artifact,now=None):
        self.service=service;self.config=config;self.inbox=inbox;self.publish_artifact=publish_artifact
        self.now=now or (lambda:datetime.now(timezone.utc))
        self.root=service.root/config_directory(config,'directory','native-continuation');self.root.mkdir(exist_ok=True)
        self.journal=ControllerIntent(self.root/'intent.db',dict(version='purchase-native-continuation/1',config=config))
        self.execution=None
    def attach_runtime(self,runtime):
        if runtime.continuation is not self:raise ValueError('P_DISPOSITION_RUNTIME_SCOPE')
        self.execution=runtime
    def recovery_purpose(self):
        return LIVE if self.config.get('recoveryPurpose')==LIVE else RECOVERY
    def target_manifest(self):
        return self.journal.get('context-'+self.recovery_purpose())
    def rpc(self,method,args=None,witnesses=None):
        return self.service.manager.kernel.rpc(OWNER,method,args,witnesses)
    def wait(self,state,**details):
        self.service.status=dict(state=state,**details);return None
    def latch(self,key,value):
        old=self.journal.get(key)
        if old is None:return self.journal.put(key,value)
        if old!=value:raise RuntimeError('P_DISPOSITION_ORIGINAL_CONFLICT')
        return old
    def coverage(self):
        if self.execution is not None:return self.execution.coverage()
        return dict(coreRoute='EXISTING_ADR008',integration='NOT_INTEGRATED',
                    targetEngine='agentscope/python',imports='NOT_RUN',agentReply='NOT_RUN',
                    protectedHosted='NOT_QUALIFIED',formalDirection='NOT_CERTIFIED')
    def inputs(self):
        inputs=self.service.journal.get('sdk-inputs');artifacts=self.service.journal.get('sdk-artifacts')
        materials=None if inputs is None else inputs.get('boot',{}).get('contextMaterials')
        if not materials or len(materials)!=2 or not artifacts or len(artifacts)!=2:return None
        if [a['ref'] for a in artifacts]!=[m['artifactRef'] for m in materials] or len({a['ref']['objectId'] for a in artifacts})!=2:return None
        # Preserve original approved input bytes/descriptors as provenance. They
        # are NOT copied into the empty original-disposition target context.
        return self.latch('source-inputs',dict(artifacts=artifacts,materialsSha256=sha(materials)))
    def horizon(self):
        """Use original EXEC T2 and current B qualification/C, never a new TTL."""
        c=self.config;profile=c['profile']
        uri=Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro'
        with closing(sqlite3.connect(uri,uri=True)) as db:
            db.execute('BEGIN')
            row=db.execute("SELECT body FROM engine_profiles WHERE tenant_id='t' AND domain_id='d' AND profile_id=?",(profile['profileRef']['objectId'],)).fetchone()
            if row is None or json.loads(row[0])!=profile:raise RuntimeError('P_WAIT_DISPOSITION_TARGET')
            q=db.execute("SELECT q.body FROM engine_qualification_records q JOIN engine_qualification_heads h USING(tenant_id,domain_id,qualification_id) WHERE q.tenant_id='t' AND q.domain_id='d' AND q.qualification_id=? AND h.deployment_id=? AND h.withdrawn=0",(c['qualification'],profile['deploymentRef']['objectId'])).fetchall()
            if len(q)!=1:raise RuntimeError('P_WAIT_DISPOSITION_TARGET')
            qualification=json.loads(q[0][0])
            if qualification['profileRef']!=profile['profileRef'] or qualification['status'] not in ('DEV_BOUNDED','QUALIFIED_SCOPE'):raise RuntimeError('P_WAIT_DISPOSITION_TARGET')
            rows=db.execute("SELECT body FROM facts WHERE tenant_id='t' AND domain_id='d' AND principal='purchase-owner' AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(body AS TEXT),'$.command.payload.attemptId')=? AND json_extract(CAST(body AS TEXT),'$.command.payload.actionRef.objectId')='p-action' AND json_extract(CAST(body AS TEXT),'$.command.payload.purpose')='EXECUTE' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1",(c['attempt'],)).fetchone()
            if rows is None:raise RuntimeError('P_WAIT_DISPOSITION_ORIGINAL_ATTEMPT')
            admitted=instant(json.loads(rows[0])['admittedAt']).replace(microsecond=0)+timedelta(seconds=180)
            bounds=[admitted,instant(qualification['validUntil'])]
            if c.get('rootBinding') is not None:bounds.append(instant(self.successor_parent()['proof']['notAfter']))
            row=db.execute("SELECT c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id='p'").fetchone()
            if row is None:raise RuntimeError('P_WAIT_DISPOSITION_CONTEXT_HORIZON')
            contract=json.loads(row[0]);context_until=instant(contract['deadline'])
            # Existing context RPC has no ADR008 expiry exception. Keep the
            # original contract bound even if the original QUERY window is later.
            if contract['purpose']!=PURPOSE or context_until<=self.now():raise RuntimeError('P_WAIT_DISPOSITION_CONTEXT_HORIZON')
            bounds.append(context_until)
            generation=db.execute("SELECT writer_generation FROM domain_state WHERE tenant_id='t' AND domain_id='d'").fetchone()
            if generation is None:raise RuntimeError('P_WAIT_DISPOSITION_CURRENT_C')
            if int(generation[0])>1:
                current=db.execute("SELECT not_after FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 ORDER BY rowid DESC LIMIT 1",(generation[0],)).fetchone()
                if current is None:raise RuntimeError('P_WAIT_DISPOSITION_CURRENT_C')
                bounds.append(instant(current[0]))
            deadline=min(bounds)
        if deadline<=self.now():raise RuntimeError('P_WAIT_DISPOSITION_HORIZON')
        return deadline.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
    def successor_parent(self):
        """Read immutable target lineage; this never authorizes a new QUERY."""
        c=self.config
        if c.get('rootBinding') is None:return None
        with closing(sqlite3.connect(Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute("SELECT t.basis,t.proof_digest FROM original_disposition_recovery_targets t JOIN continuation_targets l ON l.tenant_id=t.tenant_id AND l.domain_id=t.domain_id AND l.new_binding_id=t.binding_id JOIN continuation_records r ON r.tenant_id=l.tenant_id AND r.domain_id=l.domain_id AND r.continuation_id=l.link_id WHERE t.tenant_id='t' AND t.domain_id='d' AND t.binding_id=? AND r.state='COMMITTED' AND r.old_binding_id=l.old_binding_id",(c['oldBinding'],)).fetchone()
        if row is None:raise RuntimeError('P_WAIT_DISPOSITION_SUCCESSOR_PARENT')
        proof=json.loads(row[0]);scope=proof['basis']['scope'];root=scope.get('rootBindingRef',scope.get('predecessorBindingRef'))
        if (root!=ref(c['rootBinding']) or scope.get('workRef')!=ref('p') or scope.get('actionRef')!=ref('p-action')
                or scope.get('executeAttemptRef')!=ref(c['attempt']) or scope.get('targetProfileRef')!=c['profile']['profileRef']
                or len(row[1])!=64):raise RuntimeError('P_WAIT_DISPOSITION_SUCCESSOR_PARENT')
        return dict(proof=proof,digest=row[1],root=root)
    def exit_ready(self,recovery,*,live=False):
        if not recovery:return False
        if live:
            if not isinstance(recovery.get('collector'),dict) or not recovery.get('currentCDigest') or any(k in recovery for k in ('oldWriterExited','oldSenderExited')):return False
        elif not recovery.get('oldWriterExited') or not recovery.get('oldSenderExited'):return False
        if not recovery.get('authorityTables') or any(not recovery.get(k,{}).get('snapshot') for k in ('d','source','supervisor')):return False
        raw=recovery.get('exit',{})
        try:
            data=Path(raw['path']).read_bytes()
            if hashlib.sha256(data).hexdigest()!=raw['sha256']:return False
            receipt=json.loads(data)
            if receipt['jobZeroActive'] is not True or receipt['cleanupComplete'] is not True or receipt['activeProcesses']!=0 or int(receipt['pid'])<=0:return False
            run=self.rpc('run',dict(binding=self.config['oldBinding']));binding=self.rpc('binding',dict(binding=self.config['oldBinding']))
            # Public run snapshot intentionally exposes no OS identity. Read
            # the existing B EXITED witness, not caller-added snapshot fields.
            uri=Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro'
            with closing(sqlite3.connect(uri,uri=True)) as db:
                row=db.execute("SELECT body FROM runtime_run_heads WHERE tenant_id='t' AND domain_id='d' AND binding_id=? AND observation='EXITED' AND slot_state='RELEASED'",(self.config['oldBinding'],)).fetchone()
            identity=None if row is None else json.loads(row[0]).get('processIdentity')
            return (run['observation']=='EXITED' and run['slotState']=='RELEASED' and binding['admission']=='RETIRED' and binding['desiredMode']=='STOP' and identity==dict(pid=str(receipt['pid']),creationTime=receipt['creationTime']))
        except (KeyError,ValueError,TypeError,OSError):return False
    def pending_registration(self,purpose):return self.journal.get('registration-'+purpose)
    def head(self):
        uri=Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro'
        with closing(sqlite3.connect(uri,uri=True)) as db:
            return db.execute("SELECT r.continuation_id,r.revision,r.state FROM continuation_heads h JOIN continuation_records r USING(tenant_id,domain_id,continuation_id) WHERE h.tenant_id='t' AND h.domain_id='d' AND h.old_binding_id=?",(self.config['oldBinding'],)).fetchone()
    def proof(self,purpose,basis,deadline,recovery):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        c=self.config;name='disposition-'+purpose.lower().replace('_','-')
        statement=dict(version='v40-original-disposition-proof/1',kind='COMBINATION_QUALIFIED',scope='DEV_REGISTERED',purpose=purpose,issuerRef=ref(c['issuer']),proofRef=ref(c['initialContinuation' if purpose==H08 else 'recoveryContinuation']+'-proof'),basis=basis,enabledFeatures=[],notAfter=deadline,guarantees=GUARANTEES)
        if recovery is not None:statement['liveRecovery' if purpose==LIVE else 'recovery']=recovery
        if c.get('formal') is not None:
            statement.update(version='v40-original-disposition-proof/2',scope='FORMAL_DIRECTIONAL_COMBINATION',formal=c['formal'],notBefore=c['notBefore'])
        request=self.journal.get('proof-request-'+purpose)
        if request is None:
            request=self.journal.put('proof-request-'+purpose,dict(version='agentos-authority-inbox/1',purpose=purpose,deadline=deadline,statement=statement,originalInputs=self.inputs()))
        elif request['statement']!=statement:return self.wait('P_WAIT_DISPOSITION_PROOF_STALE',purpose=purpose)
        response=self.inbox.poll(name,request)
        if response is None or response['decision']!='APPROVE':return self.wait('P_WAIT_DISPOSITION_PROOF',purpose=purpose)
        envelope=dict(statement=statement,signature=response['qualificationSignature'])
        message=b'agentos-v40-combination/2\0'+canonical(statement) if c.get('formal') is not None else b'agentos-recovery/1\0'+hashlib.sha256(canonical(statement)).digest()
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(c['issuerPublicKey'])).verify(bytes.fromhex(envelope['signature']),message)
        registration=dict(c['proofSlots'][purpose]);path=Path(registration['manifest_path']);raw=canonical(envelope)
        if path.exists():
            if path.read_bytes()!=raw:raise RuntimeError('P_DISPOSITION_PROOF_CONFLICT')
        else:write_new(path,envelope)
        registration.update(manifest_sha256=hashlib.sha256(raw).hexdigest())
        self.latch('registration-'+purpose,registration)
        slots=json.loads(Path(self.service.manager.kernel.config).read_bytes()).get('reference_qualifications',[])
        selected=[s for s in slots if s.get('binding')==c['oldBinding'] and s.get('operation')==purpose]
        if selected!=[registration]:return self.wait('P_WAIT_DISPOSITION_PROOF_INSTALLATION',purpose=purpose,registration=registration)
        return statement
    def submit(self,stage,packet):
        self.latch('packet-'+stage,packet)
        # OriginalRpcJournal persists the exact packet before native admission;
        # repeated/lost replies never build a new expectedVersion/deadline.
        receipt=self.service.commands.rpc(OWNER,'submit',dict(command=packet['command']),packet['witnesses'])
        if receipt['status']!='COMMITTED':return self.wait('P_WAIT_DISPOSITION_COMMAND',stage=stage,receipt=receipt)
        self.latch('result-'+stage,receipt['result'])
        self.service.journal.put('disposition-packet-'+(self.config['targetRunId']+'-' if self.config.get('rootBinding') else '')+stage,packet)
        return receipt['result']
    def prepare(self,purpose,recovery=None):
        if purpose not in (H08,RECOVERY,LIVE):raise ValueError('P_DISPOSITION_PURPOSE')
        if purpose==LIVE:
            if self.config.get('rootBinding') is None or self.config.get('recoveryPurpose')!=LIVE:return self.wait('P_WAIT_DISPOSITION_LIVE_DECLARATION')
            if not isinstance(recovery,dict) or not isinstance(recovery.get('collector'),dict):return self.wait('P_WAIT_DISPOSITION_LIVE_EXIT')
        packet=self.journal.get('packet-'+purpose)
        if packet is not None:return self.submit(purpose,packet)
        c=self.config;profile=c['profile'];successor=c.get('rootBinding') is not None
        if successor and purpose not in (RECOVERY,LIVE):return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_COLD_ONLY')
        if profile.get('engineNamespace')!='agentscope/python' or profile.get('executionMode')!='HOSTED_ENGINE' or ref('synthetic.purchase.query.1') not in profile.get('operationContractRefs',[]):return self.wait('P_WAIT_DISPOSITION_TARGET')
        if self.inputs() is None:return self.wait('P_WAIT_DISPOSITION_INPUTS')
        if purpose in (RECOVERY,LIVE):
            if not successor and self.journal.get('result-'+H08) is None:return self.wait('P_WAIT_DISPOSITION_INITIAL_H08')
            if not self.exit_ready(recovery,live=purpose==LIVE):return self.wait('P_WAIT_DISPOSITION_OLD_EXIT')
        head=self.head()
        if successor:
            try:parent=self.successor_parent()
            except (RuntimeError,KeyError,sqlite3.Error):return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_PARENT')
            if head is not None:return self.wait('P_WAIT_DISPOSITION_HEAD')
        elif (purpose==H08 and head is not None) or (purpose==RECOVERY and (head is None or head[0]!=c['initialContinuation'] or head[2]!='PREPARED')):return self.wait('P_WAIT_DISPOSITION_HEAD')
        try:deadline=self.horizon()
        except RuntimeError as error:return self.wait(str(error))
        domain=self.rpc('domain');mode='SERVING' if purpose==H08 else 'RECOVERY_ONLY'
        if domain['mode']!=mode:return self.wait('P_WAIT_DISPOSITION_MODE',required=mode)
        basis=self.rpc('original-disposition-live-basis' if purpose==LIVE else 'original-disposition-basis',dict(binding=c['oldBinding'],attempt=c['attempt'],target=profile['profileRef']['objectId']))
        scope=basis['scope']
        if any(scope.get(k)!=v for k,v in dict(workRef=ref('p'),predecessorBindingRef=ref(c['oldBinding']),targetProfileRef=profile['profileRef'],targetProfileDigest=sha(profile),actionRef=ref('p-action'),executeAttemptRef=ref(c['attempt']),sourceAccountRef=ref(c['proofSlots'][purpose]['source_account_ref'])).items()):return self.wait('P_WAIT_DISPOSITION_SCOPE')
        if successor and (scope.get('rootBindingRef')!=parent['root'] or scope.get('predecessorProofDigest')!=parent['digest']):return self.wait('P_WAIT_DISPOSITION_SCOPE')
        if purpose==LIVE and scope.get('successorBindingRef')!=ref(c['targetRunId']+':0'):return self.wait('P_WAIT_DISPOSITION_SCOPE')
        proof=self.proof(purpose,basis,deadline,recovery)
        if proof is None:return None
        until=proof['notAfter'];args=dict(work='p',binding=c['oldBinding'])
        original=self.rpc('continuation-basis',args)
        projection=self.rpc('context',dict(work='p',artifacts=[],purpose=PURPOSE,expiry=until))
        context=projection['value']
        if context.get('entries')!=[] or instant(context['expiry'])>instant(until):return self.wait('P_WAIT_DISPOSITION_CONTEXT')
        self.latch('context-'+purpose,projection)
        name=c['initialContinuation' if purpose==H08 else 'recoveryContinuation'];witnesses={};published={}
        for suffix,value in (('resources',original['resourceSnapshot']),('occurrences',original['occurrenceMap']),('context',context)):
            descriptor,witness=self.publish_artifact(name+'-'+suffix,value);published[suffix]=descriptor;witnesses[descriptor['ref']['objectId']]=witness
        pins=self.rpc('reference-continuation-prepare-basis',args)
        manifest={k:original[k] for k in ('workRevision','contractRevision','planRevision','oldBindingRevision','unresolvedRefs','unresolvedDigest','waitRefs','sourceObservationWatermarks','ownerRef')}
        manifest.update(continuationRef=ref(name),workRef=ref('p'),oldBindingRef=ref(c['oldBinding']),targetDeploymentRef=profile['deploymentRef'],targetProfileRef=profile['profileRef'],requiredCapabilities=[],targetScope=self.target_scope(),confirmedArtifactRefs=[],dependencyRefs=[proof['proofRef']],reason='ORIGINAL_PURCHASE_DISPOSITION',validUntil=until,resourceSnapshotRef=published['resources'],occurrenceMapRef=published['occurrences'],targetContextManifestRef=published['context'])
        if purpose==LIVE:manifest['reason']='ORIGINAL_PURCHASE_DISPOSITION_LIVE_SDK_EXIT'
        versions=self.versions(original,domain)
        versions['continuationHead']=dict(ref=ref(c['oldBinding']),revision=str(head[1]) if head else '0')
        for key in ('control','context'):versions[key]=pins[key]
        command=extension_wire('purchase-disposition-'+name,'PrepareContinuation',EXTENSION,ref('p'),dict(manifest=manifest,basis=pins['basis']),versions,until)
        return self.submit(purpose,dict(command=command,witnesses=dict(artifacts=witnesses)))
    def target_scope(self):
        uri=Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro'
        with closing(sqlite3.connect(uri,uri=True)) as db:
            row=db.execute("SELECT body FROM engine_qualification_records WHERE tenant_id='t' AND domain_id='d' AND qualification_id=?",(self.config['qualification'],)).fetchone()
        return json.loads(row[0])['scopeRef']
    def versions(self,basis,domain):
        pairs=dict(work=('p',basis['workRevision']),contract=('contract:p:'+basis['contractRevision'],basis['contractRevision']),plan=('plan:p',basis['planRevision']),oldBinding=(self.config['oldBinding'],basis['oldBindingRevision']))
        return dict(domain=dict(ref=ref('d'),revision=domain['revision']),**{k:dict(ref=ref(v[0]),revision=v[1]) for k,v in pairs.items()})
    def commit(self):
        stage='H09';packet=self.journal.get('packet-'+stage)
        if packet is not None:return self.submit(stage,packet)
        purpose=self.recovery_purpose()
        if self.journal.get('result-'+purpose) is None:return self.wait('P_WAIT_DISPOSITION_COLD_H08')
        domain=self.rpc('domain')
        if domain['mode']!='RECOVERY_ONLY':return self.wait('P_WAIT_DISPOSITION_MODE',required='RECOVERY_ONLY')
        try:current=self.horizon()
        except RuntimeError as error:return self.wait(str(error))
        saved=self.journal.get('packet-'+purpose);manifest=saved['command']['payload']['manifest'];until=min(current,manifest['validUntil'])
        pins=self.rpc('reference-continuation-commit-basis',dict(continuation=self.config['recoveryContinuation']))
        basis=self.rpc('continuation-basis',dict(work='p',binding=self.config['oldBinding']))
        versions=self.versions(basis,domain);versions['continuation']=dict(ref=manifest['continuationRef'],revision='0')
        for key in ('control','context','qualification'):versions[key]=pins[key]
        digest=dict(kind='CONTINUATION_MANIFEST',schemaVersion='1',algorithm='SHA-256',hex=sha(dict(kind='CONTINUATION_MANIFEST',schemaVersion='1',value=manifest)))
        payload=dict(continuationRef=manifest['continuationRef'],targetRunId=self.config['targetRunId'],manifestDigest=digest,**{k:pins[k] for k in ('recoveryWitnessRefs','basisDigest','ledgerWatermark')})
        command=extension_wire('purchase-disposition-h09-'+self.config['recoveryContinuation'],'CommitContinuation',EXTENSION,ref('p'),payload,versions,until)
        return self.submit(stage,dict(command=command,witnesses=saved['witnesses']))
    def tick(self,recovery=None):
        """Advance B packets, then the explicitly attached real AS lifecycle."""
        try:
            target=self.journal.get('result-H09')
            if target is not None:
                if self.execution is not None:return self.execution.tick()
                return self.wait('P_WAIT_DISPOSITION_AS_EXECUTION',target=target,coverage=self.coverage())
            if self.config.get('rootBinding') is None and self.journal.get('result-'+H08) is None:return self.prepare(H08)
            if self.rpc('domain')['mode']!='RECOVERY_ONLY':return self.wait('P_WAIT_DISPOSITION_CUT_EXIT_COLD')
            purpose=self.recovery_purpose()
            if self.journal.get('result-'+purpose) is None:
                if self.prepare(purpose,recovery) is None:return None
            return self.commit()
        except RuntimeError as error:
            # Missing real evidence/permissions is a Service hold, never a
            # fallback to broad reference or a fabricated replacement identity.
            if str(error).startswith('HOST:'):return self.wait('P_WAIT_DISPOSITION_B_EVIDENCE',reason=str(error))
            raise
