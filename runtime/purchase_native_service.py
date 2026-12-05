"""Normal P Service wiring for the purpose-bound ADR008 cold disposition.

Configured installations opt into the H08 cold gate after the original effect.
The original P accounting remains independent. No EXEC permission is created.
"""
from contextlib import closing
from pathlib import Path
import hashlib,json,sqlite3,subprocess
from kernel_client import canonical,ref,wire
from purchase_authority import AuthorityInbox
from purchase_native_continuation_service import PurchaseNativeContinuationService,H08,RECOVERY,LIVE
from purchase_native_runtime import PurchaseNativeRuntime

class PurchaseNativeService:
    def __init__(self,service):
        self.service=service;self.base_config=service.profile['nativeContinuation'];self.previous_runtime=None
        selected=service.journal.get('native-successor-active');config=self.base_config
        if selected is not None:
            matches=[v for v in self.base_config.get('successors',[]) if v['targetRunId']==selected['targetRunId'] and hashlib.sha256(canonical(v)).hexdigest()==selected['configSha256']]
            if len(matches)!=1:raise RuntimeError('P_DISPOSITION_SUCCESSOR_DECLARATION_CHANGED')
            config=matches[0]
        self.configure(config)
    def configure(self,config):
        service=self.service
        def publish(name,value):
            descriptor=service.manager.artifacts.publish(name,canonical(value),'p','synthetic-purchase-s2',media='application/json')
            witness=service.manager.artifacts.witness(name)
            service.manager.kernel.rpc('logical:purchase-owner','artifact',dict(work='p',purpose='synthetic-purchase-s2',artifact=descriptor),{'artifacts':{name:witness}})
            return descriptor,witness
        from purchase_native_continuation_service import config_directory
        inbox=AuthorityInbox(service.root/config_directory(config,'certificationDirectory','native-certification'),config['issuerPublicKey'])
        self.continuation=PurchaseNativeContinuationService(service,config,inbox,publish_artifact=publish)
        self.runtime=PurchaseNativeRuntime(service,self.continuation);self.continuation.attach_runtime(self.runtime)
    def recovery_pending(self):
        return self.continuation.config.get('rootBinding') is not None or self.continuation.journal.get('result-'+H08) is not None
    def wait(self,state,**fields):self.service.status=dict(state=state,**fields);return False
    def finalize(self):
        """Fill only original installer-declared empty proof slots."""
        from controller_qualification import update_config
        s=self.service;config=json.loads(Path(s.manager.kernel.config).read_bytes());changed=False
        for purpose in (H08,RECOVERY,LIVE):
            registration=self.continuation.pending_registration(purpose)
            if registration is None:continue
            matches=[i for i,v in enumerate(config.get('reference_qualifications',[])) if v.get('binding')==registration['binding'] and v.get('operation')==purpose]
            if len(matches)!=1:raise RuntimeError('P_DISPOSITION_INSTALLATION_SLOT_REQUIRED')
            index=matches[0];old=config['reference_qualifications'][index]
            if old==registration:continue
            expected=dict(old,manifest_sha256=registration['manifest_sha256'])
            if old.get('manifest_sha256')!='' or expected!=registration:raise RuntimeError('P_DISPOSITION_INSTALLATION_SLOT_CHANGED')
            config['reference_qualifications'][index]=registration;changed=True
        if changed:update_config(s.manager.kernel,config)
        return changed
    def initial(self):
        s=self.service
        from purchase_native_unknown_gate import original_unknown_ready
        if (s.journal.get('effect') is None or s.journal.get('settled') is None) and not original_unknown_ready(s):return self.wait('P_WAIT_DISPOSITION_ORIGINAL_ACCOUNTING')
        if self.continuation.journal.get('result-'+H08) is None:
            result=self.continuation.prepare(H08)
            if self.finalize():return False
            if result is None:return False
        if s.journal.get('native-h08-cut') is None:
            if s.d is None:return self.wait('P_WAIT_DISPOSITION_ORIGINAL_D')
            cut=s.journal.get('native-h08-cut-source')
            if cut is None:
                cuts=s.manager.kernel.rpc('logical:purchase-egress','reference-purchase-cuts')
                if len(cuts)!=1:return self.wait('P_WAIT_DISPOSITION_EXACT_CUT')
                cut=s.journal.put('native-h08-cut-source',cuts[0]['body'])
            witness=s.journal.get('native-h08-cut-witness')
            if witness is None:
                reply=s.d.call(dict(installCut=cut));witness=reply.get('result')
                if not isinstance(witness,dict):return self.wait('P_WAIT_DISPOSITION_CUT_EFFECTIVE',reply=reply)
                s.journal.put('native-h08-cut-witness',witness)
            s.commands.rpc('logical:purchase-egress','reference-ack-purchase-cut',dict(witness=witness))
            digest=hashlib.sha256(canonical(witness)).hexdigest()
            s.command('purchase-egress','native-confirm-cut','PurchaseS2',dict(operation='ConfirmCut',witness=witness),
                witnesses={'approvals':{digest:digest}},extension='purchase-s2-1')
            s.journal.put('native-h08-cut',dict(witness=witness,sha256=digest))
        if s.journal.get('native-h08-generation') is None:
            domain=s.manager.kernel.rpc('operator','domain');s.journal.put('native-h08-generation',domain['writerGeneration']);s.checkpoint('native-h08')
        return self.wait('P_NATIVE_H08_READY')
    def recovery(self):
        s=self.service;config=self.continuation.config
        terminal_query=self.recover_terminal_query()
        if terminal_query is not None:return terminal_query
        if self.runtime.journal.get('started') is not None and getattr(self,'base_config',{}).get('successors'):
            domain=s.manager.kernel.rpc('operator','domain')
            live_successor=self.recover_live_successor(domain)
            if live_successor is not None:return live_successor
            if self.live_original_runtime(domain):
                result=self.continuation.tick(self.recovery_evidence());self.finalize();return result
            return self.recover_successor()
        if config.get('rootBinding') is not None:return self.continue_successor()
        if (self.continuation.journal.get('result-'+H08) is None or s.journal.get('native-h08-cut') is None
                or s.journal.get('native-h08-generation') is None):return self.initial()
        domain=s.manager.kernel.rpc('operator','domain')
        if domain['writerGeneration']==s.journal.get('native-h08-generation'):return self.wait('P_NATIVE_H08_READY')
        if s.workflow is None or not s.workflow.recover_failure('SDK_COLD_CONTINUATION'):return False
        old=s.manager.kernel.rpc('logical:purchase-owner','binding',dict(binding=config['oldBinding']))
        if old['admission']!='RETIRED' or old['desiredMode']!='STOP':return self.wait('P_WAIT_DISPOSITION_OLD_RETIREMENT')
        if domain['mode']!='RECOVERY_ONLY':
            if self.runtime.journal.get('started') is not None or self.runtime.journal.get('start-intent') is not None:return self.wait('P_WAIT_DISPOSITION_MODE_CHANGED')
            packet=s.journal.get('native-recovery-only-packet')
            if packet is None:
                packet=wire('purchase-native-recovery-only-'+domain['writerGeneration'],'SetDomainMode',dict(mode='RECOVERY_ONLY',scopeRefs=[],reason='Purpose-bound original disposition',evidenceRefs=[]),dict(domain=dict(ref=ref('d'),revision=domain['revision'])),s.deadline)
                s.journal.put('native-recovery-only-packet',packet)
            result=s.commands.rpc('operator','submit',dict(command=packet))
            if result['status']!='COMMITTED':return self.wait('P_WAIT_DISPOSITION_MODE',receipt=result)
        recovery=self.continuation.journal.get('cold-recovery-original')
        if recovery is None:
            recovery=self.cold_witness()
            if recovery is None:return False
            self.continuation.journal.put('cold-recovery-original',recovery)
        result=self.continuation.tick(recovery)
        self.finalize()
        return result
    def finish_authorized_query(self,query,*,_authorization=None):
        """Publish the actual authorization cut only after original SDK retirement."""
        from purchase_query import PurchaseOriginalQuery
        s=self.service;paid=PurchaseOriginalQuery(s);authorization=paid.authorize_original(query) if _authorization is None else _authorization
        if authorization is None:return False
        generation=str(authorization['scope']['writerGeneration'])
        if authorization['headRevision']=='1' and s.journal.get('checkpoint-query-first-send-authorized-generation-'+generation) is None:
            s.checkpoint('query-first-send-authorized')
        return paid.first_send_original(query,_authorization=authorization)
    def recover_terminal_query(self):
        """A later C may use a B-retired SDK's original QUERY, never revive that SDK."""
        s=self.service
        if getattr(s,'profile',{}).get('queryFirstSend')!=dict(version='query-unconsumed-first-send/2'):return None
        query=s.journal.get('original-query');failed=self.runtime.journal.get('failed-exit');started=self.runtime.journal.get('started');target=self.runtime.journal.get('target')
        if query is None or failed is None or started is None or target is None:return None
        from purchase_native_runtime import checked_receipt
        if not checked_receipt(failed.get('receipt'),started):return self.wait('P_WAIT_ORIGINAL_QUERY_IDENTITY')
        domain=s.manager.kernel.rpc('operator','domain')
        if domain['mode']!='SERVING':return self.wait('P_WAIT_ORIGINAL_QUERY_CURRENT_C')
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            row=db.execute("SELECT b.admission,b.desired_mode,h.observation,h.result,h.slot_state,h.body FROM run_bindings b JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id='t' AND b.domain_id='d' AND b.work_id='p' AND b.binding_id=?",(target['binding'],)).fetchone()
            proof=db.execute("SELECT 1 FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1",(int(domain['writerGeneration']),)).fetchone()
            original=db.execute("SELECT binding_id FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=? AND purpose='QUERY'",(query['attempt'],)).fetchone()
        if (row is None or row[:5]!=('RETIRED','STOP','EXITED','FAILED','RELEASED')
                or json.loads(row[5]).get('processIdentity')!=dict(pid=str(started['pid']),creationTime=started['creationTime'])
                or proof is None or original!=(query['binding']['objectId'],)):return self.wait('P_WAIT_ORIGINAL_QUERY_IDENTITY')
        registrations=s.manager.purchase_native_components.registrations
        if not any(k.startswith('NATIVE_SUPERVISOR_') and v['kind']=='SUPERVISOR' and Path(v['database']).resolve()==(self.runtime.root/'supervisor/supervisor.db').resolve() for k,v in registrations.items()):return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_COMPONENT')
        return self.finish_authorized_query(query)
    def recovery_evidence(self):
        return self.continuation.journal.get('live-recovery-original' if self.continuation.recovery_purpose()==LIVE else 'cold-recovery-original')
    def recover_live_successor(self,domain):
        """A declared live-parent path uses its own signed proof, never cold exits."""
        s=self.service;target=self.runtime.journal.get('target')
        if not target or domain['mode']!='RECOVERY_ONLY':return None
        choices=[v for v in self.base_config.get('successors',[]) if v.get('oldBinding')==target['binding'] and v.get('recoveryPurpose')==LIVE]
        if not choices:return None
        if len(choices)!=1:return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_DECLARATION')
        collector=s.root/'live-sdk-exit'/self.runtime.config['targetRunId']/'collector.json'
        if not collector.exists():return None
        from purchase_live_sdk_exit import capture_live_sdk_exit
        evidence=capture_live_sdk_exit(s,self.runtime)
        if evidence is None:return self.wait('P_WAIT_DISPOSITION_LIVE_SDK_EVIDENCE')
        config=choices[0];descriptor=self.runtime.descriptor();prior=s.journal.get('native-successor-active')
        selected=dict(sequence=1 if prior is None else int(prior.get('sequence',1))+1,targetRunId=config['targetRunId'],configSha256=hashlib.sha256(canonical(config)).hexdigest(),predecessor=descriptor,previousTargetRunId=None if prior is None else prior['targetRunId'],previousConfigSha256=None if prior is None else prior['configSha256'])
        key='native-successor-hop-'+config['targetRunId'];old=s.journal.get(key)
        if old is not None and old!=selected:raise RuntimeError('P_DISPOSITION_SUCCESSOR_HISTORY_CHANGED')
        if old is None:s.journal.put(key,selected)
        s.journal.put('native-successor-active',selected)
        previous=getattr(self,'previous_runtime',None)
        if previous is not None and previous is not self.runtime:previous.close()
        self.previous_runtime=self.runtime;self.configure(config)
        self.continuation.journal.put('live-recovery-original',evidence)
        result=self.continuation.tick(evidence);self.finalize();return result
    def live_original_runtime(self,domain):
        """Only this process's same-generation original AS may keep advancing."""
        runtime=self.runtime;c=self.continuation.config;s=self.service
        try:
            target=runtime.journal.get('target');started=runtime.journal.get('started');supervisor=runtime.supervisor
            if (domain['mode']!='RECOVERY_ONLY' or target is None or started is None or supervisor is None
                    or target['binding']!=c['targetRunId']+':0' or runtime.manager is None or runtime.manager.supervisor is not supervisor
                    or runtime.run.get('binding')!=target['binding'] or runtime.run.get('prepare')!=target['prepare']
                    or any(runtime.journal.get(k) is not None for k in ('completed','failed-exit','failure-intent'))):return False
            process=supervisor.processes.get(target['prepare'])
            if process is None or process.poll() is not None:return False
            actual=supervisor.observe(target['prepare'])
            if (actual.get('state') not in ('CREATED_SUSPENDED','RUNNING') or actual.get('jobZeroActive') is True
                    or str(actual.get('pid'))!=str(started['pid']) or actual.get('creationTime')!=started['creationTime']):return False
            with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                row=db.execute("SELECT basis FROM original_disposition_recovery_targets WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(target['binding'],)).fetchone()
            if row is None:return False
            proof=json.loads(row[0]);credentials=json.loads(Path(s.manager.kernel.config).read_bytes())
            return (str(proof['basis']['writerGeneration'])==str(domain['writerGeneration'])
                and str(proof['basis']['senderFence'])==str(credentials['sender_fence']))
        except (AttributeError,KeyError,ValueError,TypeError,OSError,sqlite3.Error):return False
    def recover_successor(self):
        """Retire the exact cold AS before selecting an installer-declared hop."""
        s=self.service;target=self.runtime.journal.get('target');started=self.runtime.journal.get('started')
        state=getattr(s.manager,'purchase_native_controller_state',None)
        if not target or not started or not state or not state.get('exitReceipt'):return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_EXIT')
        try:
            saved=state['saved'];descriptor=saved['application']['purchaseNativeRuntime']
            if descriptor.get('target')!=target or descriptor.get('started')!=started:return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_EXIT')
            if target['binding']!=self.continuation.config['targetRunId']+':0':return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_EXIT')
            candidates=[c for c in self.base_config['successors'] if c.get('oldBinding')==target['binding'] and c.get('rootBinding')==self.base_config['oldBinding']]
            receipt=json.loads(Path(state['exitReceipt']).read_bytes())
            role='PURCHASE_NATIVE_'+hashlib.sha256(target['binding'].encode()).hexdigest()[:16]
            expected=saved['runtimeActors'].get(role);actual=receipt.get('actors',{}).get(role)
            if (not expected or not actual or str(receipt['writerGeneration'])!=str(saved['writerGeneration']) or receipt.get('controllerWaitCompleted') is not True
                    or int(expected['pid'])!=int(started['pid']) or expected.get('creationTime')!=started['creationTime']
                    or any(actual.get(k)!=expected.get(k) for k in ('pid','creationTime','instanceNonce')) or actual.get('waitCompleted') is not True):return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_EXIT')
            components=s.manager.purchase_native_components.registrations
            if not any(k.startswith('NATIVE_SUPERVISOR_') and v['kind']=='SUPERVISOR' and Path(v['database']).resolve()==Path(descriptor['database']).resolve() for k,v in components.items()):return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_COMPONENT')
            domain=s.manager.kernel.rpc('operator','domain');current=int(domain['writerGeneration'])
            from datetime import datetime,timezone
            now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
            credentials=json.loads(Path(s.manager.kernel.config).read_bytes())
            if current<=int(saved['writerGeneration']) or domain['mode'] not in ('SERVING','RECOVERY_ONLY') or now>=s.deadline:return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_CURRENT_C')
            with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                db.execute('BEGIN')
                proof=db.execute("SELECT statement FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>? ORDER BY rowid DESC LIMIT 1",(current,now)).fetchone()
                work=db.execute("SELECT w.owner,w.commitment,c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id='p'").fetchone()
                if (proof is None or int(json.loads(proof[0])['newSenderFence'])!=int(credentials['sender_fence'])
                        or work is None or work[:2]!=('purchase-owner','ACCEPTED') or json.loads(work[2])['deadline']!=s.deadline):return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_CURRENT_C')
                admitted_query=db.execute("SELECT attempt_id FROM attempts WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action' AND purpose='QUERY' LIMIT 1").fetchone()
                if db.execute("SELECT 1 FROM continuation_targets WHERE tenant_id='t' AND domain_id='d' AND old_binding_id=?",(target['binding'],)).fetchone():return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_BRANCH')
            # Physical original SDK exit and current C have already been checked.
            # Its slow B terminal projection must not consume the original QUERY
            # send window. The owner QUERY has its own unchanged recovery Binding.
            query_confirmed=False;staged_query=None
            if admitted_query is not None:
                query=s.journal.get('original-query')
                if (getattr(s,'profile',{}).get('queryFirstSend') in (dict(version='query-unconsumed-first-send/1'),dict(version='query-unconsumed-first-send/2'))
                        and query is not None and query.get('attempt')==admitted_query[0] and domain['mode']=='SERVING'):
                    from purchase_query import PurchaseOriginalQuery
                    if s.profile['queryFirstSend']['version'].endswith('/2'):staged_query=PurchaseOriginalQuery(s).authorize_original(query)
                    else:query_confirmed=PurchaseOriginalQuery(s).first_send_original(query)
            if self.runtime.journal.get('failure-intent') is None:self.runtime.journal.put('failure-intent',dict(reason='AS_CONTROLLER_COLD_WITH_ADMITTED_QUERY' if admitted_query is not None else 'AS_CONTROLLER_COLD_BEFORE_ORIGINAL_QUERY'))
            if self.runtime.journal.get('failed-exit') is None:self.runtime.recover_failure()
            failed=self.runtime.journal.get('failed-exit')
            from purchase_native_runtime import checked_receipt
            if failed is None or not checked_receipt(failed['receipt'],started):return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_EXIT')
            with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                row=db.execute("SELECT b.admission,b.desired_mode,h.observation,h.result,h.slot_state,h.body FROM run_bindings b JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id='t' AND b.domain_id='d' AND b.work_id='p' AND b.binding_id=?",(target['binding'],)).fetchone()
            if row is None or row[:5]!=('RETIRED','STOP','EXITED','FAILED','RELEASED') or json.loads(row[5]).get('processIdentity')!=dict(pid=str(started['pid']),creationTime=started['creationTime']):return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_EXIT')
            if admitted_query is not None:
                if staged_query is not None:query_confirmed=self.finish_authorized_query(query,_authorization=staged_query)
                if query_confirmed:return self.wait('P_ORIGINAL_QUERY_CONFIRMED',attempt=admitted_query[0],originalSdk='FAILED_RELEASED')
                return self.wait('P_WAIT_ORIGINAL_QUERY',attempt=admitted_query[0],originalSdk='FAILED_RELEASED',retainOriginalReserve=True,newSendPermission=False)
            if len(candidates)!=1:return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_DECLARATION')
            config=candidates[0]
            prior=s.journal.get('native-successor-active')
            if prior is not None:
                key='native-successor-hop-'+prior['targetRunId'];original=s.journal.get(key)
                if original is not None and original!=prior:raise RuntimeError('P_DISPOSITION_SUCCESSOR_HISTORY_CHANGED')
                if original is None:s.journal.put(key,prior)
            selected=dict(sequence=1 if prior is None else int(prior.get('sequence',1))+1,
                targetRunId=config['targetRunId'],configSha256=hashlib.sha256(canonical(config)).hexdigest(),predecessor=descriptor,
                previousTargetRunId=None if prior is None else prior['targetRunId'],previousConfigSha256=None if prior is None else prior['configSha256'])
            key='native-successor-hop-'+config['targetRunId'];original=s.journal.get(key)
            if original is not None and original!=selected:raise RuntimeError('P_DISPOSITION_SUCCESSOR_HISTORY_CHANGED')
            if original is None:s.journal.put(key,selected)
            s.journal.put('native-successor-active',selected)
            previous=getattr(self,'previous_runtime',None)
            if previous is not None and previous is not self.runtime:previous.close()
            self.previous_runtime=self.runtime;self.configure(config)
            return self.continue_successor()
        except (KeyError,TypeError,ValueError,OSError,sqlite3.Error,RuntimeError) as error:return self.wait('P_WAIT_DISPOSITION_SUCCESSOR_EVIDENCE',reason=str(error))
    def continue_successor(self):
        s=self.service;c=self.continuation.config;domain=s.manager.kernel.rpc('operator','domain')
        if domain['mode']!='RECOVERY_ONLY':
            key='native-successor-recovery-only-packet-'+c['targetRunId'];packet=s.journal.get(key)
            if packet is None:
                packet=wire('purchase-native-recovery-only-'+c['targetRunId']+'-'+domain['writerGeneration'],'SetDomainMode',dict(mode='RECOVERY_ONLY',scopeRefs=[],reason='Purpose-bound original disposition successor',evidenceRefs=[]),dict(domain=dict(ref=ref('d'),revision=domain['revision'])),s.deadline);s.journal.put(key,packet)
            result=s.commands.rpc('operator','submit',dict(command=packet))
            if result['status']!='COMMITTED':return self.wait('P_WAIT_DISPOSITION_MODE',receipt=result)
        recovery=self.recovery_evidence()
        if recovery is None:
            if self.continuation.recovery_purpose()==LIVE:return self.wait('P_WAIT_DISPOSITION_LIVE_SDK_EVIDENCE')
            recovery=self.cold_witness()
            if recovery is None:return False
            self.continuation.journal.put('cold-recovery-original',recovery)
        result=self.continuation.tick(recovery);self.finalize();return result
    def cold_witness(self):
        s=self.service;state=getattr(s.manager,'purchase_native_controller_state',None)
        if not state or not state.get('exitReceipt'):
            self.wait('P_WAIT_DISPOSITION_CONTROLLER_EXIT');return None
        saved=state['saved'];raw=json.loads(Path(state['exitReceipt']).read_bytes())
        actors=saved.get('runtimeActors',{});generation=saved['writerGeneration']
        if str(raw.get('writerGeneration'))!=str(generation):raise RuntimeError('P_DISPOSITION_EXIT_GENERATION')
        for role in ('WRITER','D',*[r for r in ('SOURCE','PURCHASE_D','PURCHASE_SOURCE','SUPERVISOR') if r in actors]):
            actual=raw.get('actors',{}).get(role);expected=actors.get(role)
            if (not actual or not expected or actual.get('pid')!=expected['pid'] or actual.get('waitCompleted') is not True
                    or expected.get('instanceNonce') is not None and actual.get('instanceNonce')!=expected['instanceNonce']):raise RuntimeError('P_DISPOSITION_CONTROLLER_EXIT_REQUIRED')
        if self.continuation.config.get('rootBinding') is not None:
            original=s.journal.get('native-successor-active')['predecessor'];run=original['target']
            supervisor=None if self.previous_runtime is None else self.previous_runtime.supervisor
            if supervisor is None:
                components=getattr(s.manager,'purchase_native_components',None)
                matches=[] if components is None else [v for v in components.supervisors if Path(v.root/'supervisor.db').resolve()==Path(original['database']).resolve()]
                if len(matches)!=1:self.wait('P_WAIT_DISPOSITION_SUCCESSOR_COMPONENT');return None
                supervisor=matches[0]
        else:
            workflow=s.workflow;run=s.journal.get('sdk-run');supervisor=workflow.supervisor
        path=Path(supervisor.row(run['prepare'])[2])/'os-receipt.json'
        components=getattr(s.manager,'purchase_native_components',None)
        if components is None:
            self.wait('P_WAIT_DISPOSITION_COMPONENTS');return None
        registrations=dict(d=components.registrations['PURCHASE_D'],source=components.registrations['PURCHASE_SOURCE'],supervisor=dict(kind='SUPERVISOR',database=str(supervisor.root/'supervisor.db')))
        from installation_manifest import pinned_manifest
        _,candidate,_=pinned_manifest(saved['candidateManifest'],saved['candidateManifestSha256']);exe=Path(candidate['root'])/'target/debug/recovery-component-snapshot.exe'
        values={name:dict(database=registration['database'],snapshot=json.loads(subprocess.check_output([str(exe),registration['kind'],registration['database']],timeout=10))) for name,registration in registrations.items()}
        basis=s.manager.kernel.rpc('operator','recovery-basis')
        return dict(authorityTables=basis['ledger']['tables'],oldWriterExited=True,oldSenderExited=True,
            exit=dict(path=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest()),**values)
    def descriptor(self):return self.runtime.descriptor()
    def restore_cold_query(self,query,mapping,current,now,config):
        """Adopt this consumed QUERY's original row; never enter its send path."""
        s=self.service;h=lambda value:hashlib.sha256(canonical(value)).hexdigest()
        qm=dict(businessKey=mapping['businessKey'],requestId='p-'+mapping['businessKey'],queryOccurrence=query['task'])
        if s.journal.get('query-send-intent')!=dict(query=query,mapping=qm):return False
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            if db.execute("SELECT writer_generation,mode FROM domain_state WHERE tenant_id='t' AND domain_id='d'").fetchone()!=(current,'SERVING'):return False
            proof=db.execute("SELECT statement FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>? ORDER BY rowid DESC LIMIT 1",(current,now)).fetchone()
            work=db.execute("SELECT w.owner,w.commitment,c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id='p'").fetchone()
            if (proof is None or int(json.loads(proof[0])['newSenderFence'])!=int(config['sender_fence'])
                    or work is None or work[:2]!=('purchase-owner','ACCEPTED') or json.loads(work[2])['deadline']!=s.deadline):return False
            if db.execute("SELECT binding_id FROM actions WHERE tenant_id='t' AND domain_id='d' AND work_id='p' AND action_id='p-action'").fetchone()!=('p-run:0',):return False
            original=db.execute("SELECT action_id,binding_id,purpose,mapped_digest,mapped_body FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute'").fetchone()
            row=db.execute("SELECT action_id,binding_id,purpose,mapped_digest,mapped_body,send_grant FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?",(query['attempt'],)).fetchone()
            if (original is None or original[:4]!=('p-action','p-run:0','EXECUTE',h(mapping)) or json.loads(original[4])!=mapping
                    or row is None or row[:4]!=('p-action',query['binding']['objectId'],'QUERY',h(qm)) or json.loads(row[4])!=qm):return False
            grant=json.loads(row[5])
            if (any(grant.get(k)!=v for k,v in dict(tenant='t',domain='d',attempt_id=query['attempt'],subject_id='p-action',purpose='QUERY',mapped_request_digest=h(qm)).items())
                    or int(grant['sender_fence'])>int(config['sender_fence'])):return False
        from purchase_query import consumed_query_grant
        consumed_query_grant(s,query,qm)
        with closing(sqlite3.connect((s.root/'source.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            found=db.execute('SELECT receipt FROM s2_queries WHERE occurrence=? AND request=?',(query['task'],qm['requestId'])).fetchone()
            executed=db.execute('SELECT receipt FROM requests WHERE request_id=?',(qm['requestId'],)).fetchone()
            order=db.execute('SELECT amount FROM orders WHERE request_id=?',(qm['requestId'],)).fetchone()
            if found is None or executed is None or order is None:return False
            actual=json.loads(found[0])
            if actual.get('state')!='COMMITTED' or actual!=json.loads(executed[0]) or order[0]!=actual.get('amount') or order[0]!=mapping['parameters']['totalMinor']:return False
        from purchase_query import PurchaseOriginalQuery
        if not PurchaseOriginalQuery(s).observe(query):return False
        effect=s.journal.get('effect')
        return bool(effect and effect.get('query')==query and effect.get('requestId')==qm['requestId']
            and all(effect['observation']['rawResponse'].get(k)==v for k,v in actual.items()))
    def terminal_query_evidence(self,domain,now,config):
        """Read an already retired SDK's evidence under an adopted later C.

        A parent-only cold receipt cannot attest to that SDK's earlier death.
        The explicit /2 route instead requires its persisted native receipt,
        exact B terminal head and that same old Supervisor in current C.
        """
        s=self.service
        if s.profile.get('queryFirstSend')!=dict(version='query-unconsumed-first-send/2'):return False
        from purchase_native_runtime import checked_receipt
        target=self.runtime.journal.get('target');started=self.runtime.journal.get('started');failed=self.runtime.journal.get('failed-exit')
        if (not target or not started or not failed or not checked_receipt(failed.get('receipt'),started)
                or any(failed.get('snapshot',{}).get(key)!=value for key,value in dict(observation='EXITED',result='FAILED',slotState='RELEASED').items())
                or self.runtime.journal.get('completed') is not None or domain['mode']!='SERVING'):return False
        expected=(self.runtime.root/'supervisor/supervisor.db').resolve();components=s.manager.purchase_native_components.registrations
        registrations=[name for name,value in components.items() if name.startswith('NATIVE_SUPERVISOR_') and value['kind']=='SUPERVISOR' and Path(value['database']).resolve()==expected]
        if len(registrations)!=1:return False
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            row=db.execute("SELECT b.admission,b.desired_mode,h.observation,h.result,h.slot_state,h.body FROM run_bindings b JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id='t' AND b.domain_id='d' AND b.work_id='p' AND b.binding_id=?",(target['binding'],)).fetchone()
            proof=db.execute("SELECT registration,statement FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>? ORDER BY rowid DESC LIMIT 1",(int(domain['writerGeneration']),now)).fetchone()
            installation=db.execute('SELECT installation_id FROM authority_installation WHERE installation_key=1').fetchone()
        if (row is None or row[:5]!=('RETIRED','STOP','EXITED','FAILED','RELEASED')
                or json.loads(row[5]).get('processIdentity')!=dict(pid=str(started['pid']),creationTime=started['creationTime']) or proof is None):return False
        registration,statement=map(json.loads,proof);name=registrations[0];registered=registration.get('components',{}).get(name)
        return bool(registered and registered['kind']=='SUPERVISOR' and Path(registered['database']).resolve()==expected
            and statement.get('components',{}).get(name,{}).get('kind')=='SUPERVISOR'
            and installation==(statement['basis']['installationId'],) and int(statement['newSenderFence'])==int(config['sender_fence']))
    def reconcile_cold_original(self):
        """Current owner may settle an observed original after AS reply loss.

        This neither completes/restarts the failed SDK nor refreshes its old
        directional proof. P5 still uses current Serving and original deadline.
        """
        s=self.service;state=getattr(s.manager,'purchase_native_controller_state',None)
        if not state or not state.get('exitReceipt'):return False
        try:
            saved=state['saved'];descriptor=saved['application']['purchaseNativeRuntime']
            target=self.runtime.journal.get('target');started=self.runtime.journal.get('started')
            if target is None or started is None or descriptor.get('target')!=target or descriptor.get('started')!=started:return False
            binding=target['binding'];role='PURCHASE_NATIVE_'+hashlib.sha256(binding.encode()).hexdigest()[:16]
            expected=saved['runtimeActors'].get(role);receipt=json.loads(Path(state['exitReceipt']).read_bytes());actual=receipt.get('actors',{}).get(role)
            terminal_original=expected is None and actual is None and s.profile.get('queryFirstSend')==dict(version='query-unconsumed-first-send/2')
            if (binding!=self.continuation.config['targetRunId']+':0'
                    or str(receipt['writerGeneration'])!=str(saved['writerGeneration']) or receipt.get('controllerWaitCompleted') is not True):return False
            if not terminal_original and (not expected or not actual or int(expected['pid'])!=int(started['pid'])
                    or expected.get('creationTime')!=started['creationTime']
                    or any(actual.get(k)!=expected.get(k) for k in ('pid','creationTime','instanceNonce')) or actual.get('waitCompleted') is not True):return False
            components=s.manager.purchase_native_components.registrations
            if not any(name.startswith('NATIVE_SUPERVISOR_') and reg['kind']=='SUPERVISOR' and Path(reg['database']).resolve()==Path(descriptor['database']).resolve() for name,reg in components.items()):return False
            domain=s.manager.kernel.rpc('operator','domain');current=int(domain['writerGeneration'])
            if domain['mode']!='SERVING' or current<=int(saved['writerGeneration']):return False
            from datetime import datetime,timezone
            now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
            if s.deadline<=now:return False
            config=json.loads(Path(s.manager.kernel.config).read_bytes());effect=s.journal.get('effect');query=s.journal.get('original-query');mapping=s.journal.get('mapping')
            if terminal_original and not self.terminal_query_evidence(domain,now,config):return False
            if not query or not mapping:return False
            from purchase_query import consumed_query_grant,query_first_send_authorization
            qm=dict(businessKey=mapping['businessKey'],requestId='p-'+mapping['businessKey'],queryOccurrence=query['task'])
            if query_first_send_authorization(s.manager.kernel.database,query['attempt'],qm) is not None:consumed_query_grant(s,query,qm)
            if not effect:
                if not self.restore_cold_query(query,mapping,current,now,config):return False
                effect=s.journal.get('effect')
            observation=effect['observation'];raw=observation.get('rawResponse',{})
            h=lambda v:hashlib.sha256(canonical(v)).hexdigest()
            if (effect.get('query')!=query or effect['requestId']!='p-'+mapping['businessKey'] or observation['subjectId']!='p-action'
                    or observation['attemptId']!=query['attempt'] or observation['purpose']!='QUERY'
                    or raw.get('knowledge')!='CONFIRMED' or raw.get('state')!='COMMITTED'
                    or raw.get('businessKey')!=mapping['businessKey'] or raw.get('parametersDigest')!=h(mapping['parameters'])):return False
            uri=Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro'
            with closing(sqlite3.connect(uri,uri=True)) as db:
                db.execute('BEGIN')
                if db.execute("SELECT writer_generation,mode FROM domain_state WHERE tenant_id='t' AND domain_id='d'").fetchone()!=(current,'SERVING'):return False
                proof=db.execute("SELECT statement FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>? ORDER BY rowid DESC LIMIT 1",(current,now)).fetchone()
                if proof is None or int(json.loads(proof[0])['newSenderFence'])!=int(config['sender_fence']):return False
                work=db.execute("SELECT w.owner,w.commitment,c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id='p'").fetchone()
                if work is None or work[:2]!=('purchase-owner','ACCEPTED') or json.loads(work[2])['deadline']!=s.deadline:return False
                if db.execute("SELECT binding_id,effect_knowledge FROM actions WHERE tenant_id='t' AND domain_id='d' AND work_id='p' AND action_id='p-action'").fetchone()!=('p-run:0','CONFIRMED'):return False
                original=db.execute("SELECT action_id,binding_id,purpose,mapped_digest,mapped_body FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute'").fetchone()
                qm=dict(businessKey=mapping['businessKey'],requestId=effect['requestId'],queryOccurrence=query['task'])
                q=db.execute("SELECT action_id,binding_id,purpose,mapped_digest,mapped_body FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?",(query['attempt'],)).fetchone()
                adopted=db.execute("SELECT body FROM source_observations WHERE tenant_id='t' AND domain_id='d' AND observation_id=?",(observation['observationId'],)).fetchone()
                if (original is None or original[:4]!=('p-action','p-run:0','EXECUTE',h(mapping)) or json.loads(original[4])!=mapping
                        or q is None or q[:4]!=('p-action',query['binding']['objectId'],'QUERY',h(qm)) or json.loads(q[4])!=qm
                        or observation['mappedRequestDigest']!=h(qm) or adopted is None or json.loads(adopted[0])!=observation):return False
                from purchase_first_send_delivery import original_query
                if original_query(s,db,effect,mapping)!=query:return False
            if not terminal_original:
                if self.runtime.journal.get('failure-intent') is None:self.runtime.journal.put('failure-intent',dict(reason='AS_CONTROLLER_COLD_AFTER_ORIGINAL_QUERY'))
                self.runtime.recover_failure()
            failed=self.runtime.journal.get('failed-exit')
            if failed is None:return False
            from purchase_native_runtime import checked_receipt,checked_terminal
            if not checked_receipt(failed['receipt'],started):return False
            with closing(sqlite3.connect(uri,uri=True)) as db:
                row=db.execute("SELECT h.observation,h.result,h.slot_state,h.body,b.admission,b.desired_mode FROM runtime_run_heads h JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE h.tenant_id='t' AND h.domain_id='d' AND h.binding_id=? AND b.work_id='p'",(binding,)).fetchone()
                if (row is None or row[0]!='EXITED' or row[1] not in ('FAILED','FINISHED') or row[2]!='RELEASED' or row[4:]!=('RETIRED','STOP')
                        or json.loads(row[3])['processIdentity']!=dict(pid=str(started['pid']),creationTime=started['creationTime'])):return False
                result=row[1]
            if result=='FINISHED' and (not checked_receipt(failed['receipt'],started,finished=True)
                    or not checked_terminal(self.runtime.journal.get('terminal'),self.runtime.journal.get('reply-intent'),self.continuation.config['attempt'])):return False
            s.journal.put('native-cold-original-disposition',dict(version='native-cold-original-disposition/1',binding=binding,started=started,originalQuery=query,observationId=observation['observationId'],writerGeneration=str(current),senderFence=str(config['sender_fence']),originalDeadline=s.deadline,sdkResult=result,newSdkOrQueryPermission=False))
            return True
        except (KeyError,ValueError,TypeError,OSError,sqlite3.Error,RuntimeError):return False
    def owns_recovery_mode(self,domain):
        """Keep the original same-parent mode; this grants no new SDK or QUERY."""
        s=self.service;c=self.continuation.config;successor=c.get('rootBinding') is not None
        packet=s.journal.get('native-successor-recovery-only-packet-'+c['targetRunId'] if successor else 'native-recovery-only-packet')
        expected='purchase-native-recovery-only-'+(c['targetRunId']+'-' if successor else '')+str(domain['writerGeneration'])
        inherited=None
        if domain.get('mode')!='RECOVERY_ONLY':return False
        try:
            if packet is None and successor and c.get('recoveryPurpose')==LIVE:
                import os
                # Only the exact installed LIVE successor may retain its original
                # AS1 mode. COLD still requires its own greater-generation packet.
                evidence=self.continuation.journal.get('live-recovery-original')
                if not evidence:return False
                root=Path(s.manager.root).resolve();profile_path=root/'purchase-installation.json'
                if Path(evidence['installationProfile']['path']).resolve()!=profile_path:return False
                raw=profile_path.read_bytes();profile=json.loads(raw)
                if hashlib.sha256(raw).hexdigest()!=evidence['installationProfile']['sha256'] or profile!=s.profile:return False
                base=profile['nativeContinuation']
                from purchase_live_sdk_exit import declared_live_predecessor
                declared=declared_live_predecessor(profile,c['oldBinding'])
                if (base!=self.base_config or declared is None or declared[1]!=c
                        or c['rootBinding']!=base['oldBinding'] or evidence['targetRunId']!=c['targetRunId']):return False
                predecessor=declared[0]
                selected=s.journal.get('native-successor-active')
                if selected is None or selected.get('targetRunId')!=c['targetRunId'] or selected.get('configSha256')!=hashlib.sha256(canonical(c)).hexdigest():return False
                collector_path=s.root/'live-sdk-exit'/predecessor['targetRunId']/'collector.json'
                if Path(evidence['collector']['path']).resolve()!=collector_path.resolve():return False
                raw=collector_path.read_bytes()
                if hashlib.sha256(raw).hexdigest()!=evidence['collector']['sha256']:return False
                collector=json.loads(raw);actors=collector['beforeActors'];policy=collector['policyBefore']
                if collector['version']!='live-parent-sdk-exit/1' or collector['oldBinding']!=ref(c['oldBinding']) or set(actors)!={'CONTROLLER','WRITER','D','SOURCE','PURCHASE_D','PURCHASE_SOURCE'} or actors!=collector['afterActors'] or policy!=collector['policyAfter'] or policy.get('sequence')!=0:return False
                checkpoint_path=Path(collector['checkpoint']['path']).resolve()
                if checkpoint_path.parent!=(root/'controller/checkpoints').resolve():return False
                raw=checkpoint_path.read_bytes()
                if hashlib.sha256(raw).hexdigest()!=collector['checkpoint']['sha256']:return False
                saved=json.loads(raw)
                with closing(sqlite3.connect((checkpoint_path.parent/'checkpoints.db').as_uri()+'?mode=ro',uri=True)) as registry:
                    if registry.execute('SELECT path,sha256 FROM checkpoints WHERE sequence=?',(saved['sequence'],)).fetchone()!=(checkpoint_path.name,collector['checkpoint']['sha256']):return False
                if (saved['writerGeneration']!=str(domain['writerGeneration']) or saved['controllerPid']!=os.getpid() or saved['writerPid']!=s.manager.kernel.process.pid
                        or actors['CONTROLLER']['pid']!=str(saved['controllerPid']) or actors['CONTROLLER']['instanceNonce']!=saved['controllerNonce'] or actors['WRITER']['pid']!=str(saved['writerPid'])
                        or saved['purchaseInstallationPin']['sourceSha256']!=evidence['installationProfile']['sha256'] or saved['purchaseInstallationPin']['profile']!=profile):return False
                descriptor=saved['application']['purchaseNativeRuntime'];sdk=collector['sdk']
                if descriptor['target']['binding']!=c['oldBinding'] or str(descriptor['started']['pid'])!=sdk['pid'] or descriptor['started']['creationTime']!=sdk['creationTime']:return False
                if predecessor!=base and not self.prior_live_mode_evidence(predecessor,selected,evidence,collector,profile):return False
                packet=s.journal.get('native-recovery-only-packet');expected='purchase-native-recovery-only-'+str(domain['writerGeneration'])
                inherited=(evidence,collector)
            if packet is None or packet.get('requestId')!=expected:return False
            from datetime import datetime,timezone
            now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
            with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                db.execute('BEGIN')
                row=db.execute("SELECT body FROM facts WHERE tenant_id='t' AND domain_id='d' AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='SetDomainMode' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq DESC LIMIT 1").fetchone()
                if row is None:return False
                fact=json.loads(row[0])
                if fact.get('command')!=packet or str(fact.get('writerGeneration'))!=str(domain['writerGeneration']) or packet['payload']['mode']!='RECOVERY_ONLY':return False
                if inherited is None:
                    return db.execute("SELECT 1 FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>? LIMIT 1",(int(domain['writerGeneration']),now)).fetchone() is not None
                current=db.execute("SELECT digest,statement,registration FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>? ORDER BY rowid DESC LIMIT 1",(int(domain['writerGeneration']),now)).fetchone()
                if current is None:return False
                if inherited is not None:
                    evidence,collector=inherited;statement=json.loads(current[1]);registration=json.loads(current[2]);credentials=json.loads(Path(s.manager.kernel.config).read_bytes())
                    if current[0]!=evidence['currentCDigest'] or str(statement['newSenderFence'])!=str(credentials['sender_fence']) or Path(registration['components']['PURCHASE_D']['database']).resolve()!=(s.root/'d.db').resolve():return False
                    parent=db.execute("SELECT basis FROM original_disposition_recovery_targets WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(c['oldBinding'],)).fetchone()
                    if parent is None:return False
                    parent=json.loads(parent[0]);scope=parent['basis']['scope']
                    if (parent['basis']['writerGeneration']!=str(domain['writerGeneration']) or parent['basis']['senderFence']!=str(statement['newSenderFence']) or parent['notAfter']<=now
                            or scope['workRef']!=ref('p') or scope['ownerRef']!=ref('purchase-owner') or scope['executeAttemptRef']!=ref(c['attempt']) or scope.get('rootBindingRef',scope['predecessorBindingRef'])!=ref(c['rootBinding'])):return False
                    old=db.execute("SELECT b.admission,b.desired_mode,h.observation,h.result,h.slot_state,h.body FROM run_bindings b JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id='t' AND b.domain_id='d' AND b.binding_id=?",(c['oldBinding'],)).fetchone()
                    if old is None or old[:5]!=('RETIRED','STOP','EXITED','FAILED','RELEASED') or json.loads(old[5])['processIdentity']!=dict(pid=collector['sdk']['pid'],creationTime=collector['sdk']['creationTime']):return False
                    work=db.execute("SELECT w.owner,w.commitment,c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id='p'").fetchone()
                    if work is None or work[0]!='purchase-owner' or work[1] not in ('ACCEPTED','CLOSING'):return False
                    contract=json.loads(work[2])
                    if contract['purpose']!='synthetic-purchase-s2' or contract['deadline']!=s.deadline or s.deadline<=now:return False
                return True
        except (AttributeError,KeyError,ValueError,TypeError,OSError,sqlite3.Error):return False
    def prior_live_mode_evidence(self,predecessor,selected,evidence,collector,profile):
        """The second finite LIVE hop retains the first same-parent proof history."""
        s=self.service;base=profile['nativeContinuation'];h=lambda value:hashlib.sha256(canonical(value)).hexdigest()
        prior=s.journal.get('native-successor-hop-'+predecessor['targetRunId'])
        if (not prior or prior.get('sequence')!=1 or selected.get('sequence')!=2
                or prior.get('targetRunId')!=predecessor['targetRunId'] or prior.get('configSha256')!=h(predecessor)
                or prior.get('previousTargetRunId') is not None or prior.get('previousConfigSha256') is not None
                or selected.get('previousTargetRunId')!=prior['targetRunId'] or selected.get('previousConfigSha256')!=prior['configSha256']
                or prior.get('predecessor',{}).get('target',{}).get('binding')!=base['targetRunId']+':0'):return False
        from purchase_native_continuation_service import config_directory
        path=s.root/config_directory(predecessor,'directory','native-continuation')/'intent.db'
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute("SELECT body FROM controller_intent WHERE name='live-recovery-original'").fetchone()
        if row is None:return False
        previous=json.loads(row[0]);old_path=s.root/'live-sdk-exit'/base['targetRunId']/'collector.json'
        if (previous['installationProfile']!=evidence['installationProfile'] or previous['targetRunId']!=predecessor['targetRunId']
                or previous['currentCDigest']!=evidence['currentCDigest'] or Path(previous['collector']['path']).resolve()!=old_path.resolve()):return False
        raw=old_path.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=previous['collector']['sha256']:return False
        old=json.loads(raw)
        if (old.get('version')!='live-parent-sdk-exit/1' or old.get('oldBinding')!=ref(base['targetRunId']+':0')
                or old['beforeActors']!=old['afterActors'] or old['beforeActors']!=collector['beforeActors']
                or old['policyBefore']!=old['policyAfter'] or old['policyBefore']!=collector['policyBefore']):return False
        cp_path=Path(old['checkpoint']['path']).resolve();raw=cp_path.read_bytes()
        if cp_path.parent!=(Path(s.manager.root)/'controller/checkpoints').resolve() or hashlib.sha256(raw).hexdigest()!=old['checkpoint']['sha256']:return False
        saved=json.loads(raw)
        with closing(sqlite3.connect((cp_path.parent/'checkpoints.db').as_uri()+'?mode=ro',uri=True)) as db:
            registered=db.execute('SELECT path,sha256 FROM checkpoints WHERE sequence=?',(saved['sequence'],)).fetchone()
        return bool(registered==(cp_path.name,old['checkpoint']['sha256']) and saved['purchaseInstallationPin']['profile']==profile
            and saved['purchaseInstallationPin']['sourceSha256']==evidence['installationProfile']['sha256']
            and str(saved['controllerPid'])==old['beforeActors']['CONTROLLER']['pid']
            and saved['controllerNonce']==old['beforeActors']['CONTROLLER']['instanceNonce']
            and str(saved['writerPid'])==old['beforeActors']['WRITER']['pid']
            and old['sdk']['pid']!=collector['sdk']['pid']
            and saved['application']['purchaseNativeRuntime']['target']['binding']==base['targetRunId']+':0'
            and str(saved['application']['purchaseNativeRuntime']['started']['pid'])==old['sdk']['pid']
            and saved['application']['purchaseNativeRuntime']['started']['creationTime']==old['sdk']['creationTime'])
    def close(self):
        self.runtime.close()
        if getattr(self,'previous_runtime',None) is not None:self.previous_runtime.close();self.previous_runtime=None
