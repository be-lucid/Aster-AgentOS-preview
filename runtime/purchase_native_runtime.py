"""Normal P's narrow ADR008 AS successor; no authority signer or SDK EXEC.

Installation fixes AS profile/qualification and H08/RECOVERY slots beforehand.
The Host retains the only original QUERY driver. Original input descriptors
remain provenance in the predecessor journal; target context must be empty.
Missing receipts, deadlines or current C hold the original with an owner.
"""
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
import hashlib,json,sqlite3,time
from kernel_client import canonical,ref
from controller_serving import ControllerIntent
from purchase_native_recovery import instant
from purchase_workflow_service import scoped_manager,PurchaseKernel

OWNER='logical:purchase-owner'

def checked_receipt(receipt,started,*,finished=False):
    try:
        return (int(started['pid'])>0 and str(receipt['pid'])==str(started['pid'])
                and receipt['creationTime']==started['creationTime']
                and receipt['state'] in ('EXITED','FAILED')
                and receipt['jobZeroActive'] is True and receipt['cleanupComplete'] is True
                and receipt['activeProcesses']==0
                and (not finished or (receipt['state']=='EXITED' and receipt['exitCode']==0)))
    except (KeyError,ValueError,TypeError):return False

def checked_result(result,attempt):
    if (not isinstance(result,dict) or result.get('actionRef')!=ref('p-action')
            or result.get('attemptRef')!=ref(attempt)
            or result.get('effectKnowledge') not in ('NO_ATTEMPT','POSSIBLE','CONFIRMED','CONFIRMED_ABSENT','PARTIAL','DISPUTED')
            or not isinstance(result.get('originalQueries'),list)
            or any(not isinstance(row,dict) for row in result['originalQueries'])):
        raise RuntimeError('P_DISPOSITION_ORIGINAL_RESULT_SCOPE')
    return result

def checked_terminal(terminal,reply,attempt):
    """A Worker terminal is valid only for its exact original Host reply."""
    try:
        if not isinstance(reply,dict) or reply.get('status')!='OBSERVED':return False
        result=checked_result(reply.get('result'),attempt)
        return terminal==dict(event='finished',result=result,nativeSession='original-disposition',authority='ORIGINAL_OBSERVED')
    except RuntimeError:return False

class PurchaseNativeRuntime:
    def __init__(self,service,continuation,*,supervisor=None,capabilities=None,image_manifest=None,event_reader_factory=None,now=None):
        self.service=service;self.continuation=continuation;self.config=continuation.config
        self.supervisor=supervisor;self.capabilities=capabilities;self.image_manifest=image_manifest
        self.event_reader_factory=event_reader_factory;self.events=None;self.manager=None
        self.owns_supervisor=supervisor is None;self.now=now or (lambda:datetime.now(timezone.utc))
        from purchase_native_continuation_service import config_directory
        self.root=service.root/config_directory(self.config,'runtimeDirectory','disposition-runtime');self.root.mkdir(exist_ok=True)
        self.journal=ControllerIntent(self.root/'intent.db',dict(version='purchase-native-runtime/1',config=self.config))
    def wait(self,state,**details):
        self.service.status=dict(state=state,**details);return self.service.status
    def latch(self,key,value):
        old=self.journal.get(key)
        if old is None:return self.journal.put(key,value)
        if old!=value:raise RuntimeError('P_DISPOSITION_RUNTIME_ORIGINAL_CONFLICT:'+key)
        return old
    def coverage(self):
        return dict(coreRoute='EXISTING_ADR008',integration='SERVICE_PATH_IMPLEMENTED',targetEngine='agentscope/python',
                    imports='OBSERVED' if self.journal.get('loaded') else 'NOT_RUN',agentReply='OBSERVED' if self.journal.get('terminal') else 'NOT_RUN',
                    protectedHosted='NOT_QUALIFIED',formalDirection='NOT_CERTIFIED')
    def context(self):
        projection=self.continuation.target_manifest()
        if (not isinstance(projection,dict) or projection.get('value',{}).get('entries')!=[]
                or projection.get('manifestRef')!=ref(projection.get('manifestRef',{}).get('objectId'))):
            raise RuntimeError('P_DISPOSITION_TARGET_CONTEXT_REQUIRED')
        return projection
    def target(self):
        c=self.config;target=c['targetRunId']+':0'
        uri=Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro'
        with closing(sqlite3.connect(uri,uri=True)) as db:
            db.execute('BEGIN')
            row=db.execute("SELECT r.body,b.prepare_dispatch FROM continuation_records r JOIN continuation_targets t ON t.tenant_id=r.tenant_id AND t.domain_id=r.domain_id AND t.link_id=r.continuation_id JOIN run_bindings b ON b.tenant_id=t.tenant_id AND b.domain_id=t.domain_id AND b.binding_id=t.new_binding_id WHERE r.tenant_id='t' AND r.domain_id='d' AND r.continuation_id=? AND r.state='COMMITTED' AND t.old_binding_id=? AND t.new_binding_id=? AND b.work_id='p'",(c['recoveryContinuation'],c['oldBinding'],target)).fetchone()
            if row is None:return None
            manifest=json.loads(row[0]);packet=self.continuation.journal.get('packet-H09')
            if (packet is None or manifest!=self.continuation.journal.get('packet-'+self.config.get('recoveryPurpose','ORIGINAL_DISPOSITION_RECOVERY'))['command']['payload']['manifest']
                    or manifest.get('targetProfileRef')!=c['profile']['profileRef']):raise RuntimeError('P_DISPOSITION_H09_SCOPE')
            facts=db.execute("SELECT body FROM facts WHERE tenant_id='t' AND domain_id='d' AND principal='purchase-owner' AND json_extract(CAST(body AS TEXT),'$.command.requestId')=?",(packet['command']['requestId'],)).fetchall()
            if len(facts)!=1:raise RuntimeError('P_DISPOSITION_H09_ORIGINAL_RECEIPT_REQUIRED')
            fact=json.loads(facts[0][0]);receipt=fact['result']
            if fact['command']!=packet['command'] or receipt.get('status')!='COMMITTED' or receipt['result'].get('newBindingRef')!=ref(target) or receipt['result'].get('prepareDispatchId')!=row[1]:raise RuntimeError('P_DISPOSITION_H09_ORIGINAL_RECEIPT_REQUIRED')
            original=db.execute("SELECT action_id,binding_id FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?",(c['attempt'],)).fetchone()
            old=db.execute("SELECT admission,desired_mode FROM run_bindings WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(c['oldBinding'],)).fetchone()
            exited=db.execute("SELECT observation,slot_state FROM runtime_run_heads WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(c['oldBinding'],)).fetchone()
            if original!=('p-action',c.get('rootBinding',c['oldBinding'])) or old!=('RETIRED','STOP') or exited!=('EXITED','RELEASED'):raise RuntimeError('P_DISPOSITION_OLD_EXIT_REQUIRED')
            if c.get('rootBinding') is not None:self.continuation.successor_parent()
        return dict(binding=target,prepare=row[1],manifest=self.context(),h09Sha256=hashlib.sha256(canonical(fact)).hexdigest())
    def horizon(self,target):
        bounds=[self.continuation.horizon(),self.service.deadline]
        saved=self.continuation.journal.get('packet-'+self.config.get('recoveryPurpose','ORIGINAL_DISPOSITION_RECOVERY'))
        bounds.append(saved['command']['payload']['manifest']['validUntil'])
        uri=Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro'
        with closing(sqlite3.connect(uri,uri=True)) as db:
            row=db.execute("SELECT q.body,b.adopted_revision,h.revision,h.withdrawn,h.qualification_id,b.qualification_id FROM engine_binding_profiles b JOIN engine_qualification_records q ON q.tenant_id=b.tenant_id AND q.domain_id=b.domain_id AND q.qualification_id=b.qualification_id JOIN engine_profiles p ON p.tenant_id=b.tenant_id AND p.domain_id=b.domain_id AND p.profile_id=b.profile_id JOIN engine_qualification_heads h ON h.tenant_id=b.tenant_id AND h.domain_id=b.domain_id AND h.deployment_id=json_extract(CAST(p.body AS TEXT),'$.deploymentRef.objectId') AND h.scope_id=json_extract(CAST(q.body AS TEXT),'$.scopeRef.objectId') WHERE b.tenant_id='t' AND b.domain_id='d' AND b.binding_id=?",(target['binding'],)).fetchone()
        if row is None or row[1]!=row[2] or row[3]!=0 or row[4]!=row[5] or row[5]!=self.config['qualification']:raise RuntimeError('P_DISPOSITION_CURRENT_QUALIFICATION_REQUIRED')
        q=json.loads(row[0]);bounds.append(q['validUntil']);self.qualification=q
        if q['profileRef']!=self.config['profile']['profileRef']:raise RuntimeError('P_DISPOSITION_CURRENT_QUALIFICATION_REQUIRED')
        deadline=min(bounds,key=instant)
        if instant(deadline)<=self.now():raise RuntimeError('P_DISPOSITION_ORIGINAL_DEADLINE')
        return deadline
    def current_terminal_supervisor(self,image):
        """Borrow the actual current-C owner only to reconcile an old dead SDK.

        This shares no image identity cache and authorizes no start. A missing
        original or current proof falls back to ordinary fresh construction.
        """
        try:
            target=self.journal.get('target');started=self.journal.get('started')
            if (not target or not started or target['binding']!=self.config['targetRunId']+':0'
                    or not (self.journal.get('failure-intent') or self.journal.get('failed-exit'))):return None
            manager=self.service.manager;components=manager.purchase_native_components
            saved=manager.purchase_native_controller_state['saved'];original=saved['application']['purchaseNativeRuntime']
            root=(self.root/'supervisor').resolve();database=root/'supervisor.db'
            if (original['target']!=target or original['started']!=started
                    or Path(original['root']).resolve()!=self.root.resolve()
                    or Path(original['database']).resolve()!=database or Path(original['image']).resolve()!=image):return None
            registered=[name for name,value in components.registrations.items() if name.startswith('NATIVE_SUPERVISOR_')
                and value['kind']=='SUPERVISOR' and Path(value['database']).resolve()==database]
            owned=[owner for owner in components.supervisors if Path(owner.root).resolve()==root
                and Path(owner.image).resolve()==image and not owner.processes]
            if len(registered)!=1 or len(owned)!=1:return None
            # A pending/blocked/unknown original stop must retain the normal
            # PurchaseKernel startup lookup and exact logical owner mapping.
            if owned[0].stop_journal.pending()!=[]:return None
            domain=manager.kernel.rpc('operator','domain');generation=int(domain['writerGeneration'])
            if domain['mode']!='SERVING' or generation<=int(saved['writerGeneration']):return None
            now=self.now().strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
            with closing(sqlite3.connect(Path(manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                db.execute('BEGIN')
                row=db.execute("SELECT registration,statement FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>? ORDER BY rowid DESC LIMIT 1",(generation,now)).fetchone()
            if row is None:return None
            registration,statement=map(json.loads,row)
            if (registration['components']!=components.registrations
                    or str(statement['basis']['writerGeneration'])!=str(generation)
                    or str(statement['newSenderFence'])!=str(components.fence)
                    or statement['components'][registered[0]]['kind']!='SUPERVISOR'):return None
            return owned[0]
        except (AttributeError,KeyError,TypeError,ValueError,OSError,RuntimeError,sqlite3.Error):return None
    def runtime(self,deadline):
        if self.manager is not None:
            self.manager.deadline=deadline;return self.manager
        image=Path(self.config['image']).resolve();leases=self.service.manager.image_leases
        if str(image) not in leases:raise RuntimeError('P_DISPOSITION_IMAGE_LEASE_REQUIRED')
        if self.image_manifest is None:
            from capabilities import registered_image
            self.image_manifest=registered_image('agentscope/python')
        if Path(self.image_manifest['image']).resolve()!=image:raise RuntimeError('P_DISPOSITION_AS_IMAGE_SCOPE')
        if self.supervisor is None:
            self.supervisor=self.current_terminal_supervisor(image)
            if self.supervisor is not None:self.owns_supervisor=False
            else:
                from supervisor import Supervisor
                self.supervisor=Supervisor(self.root/'supervisor',image,recovery_rpc=PurchaseKernel(self.service).rpc,image_lease=leases[str(image)])
        if Path(self.supervisor.root).resolve()!=(self.root/'supervisor').resolve() or Path(self.supervisor.image).resolve()!=image:raise RuntimeError('P_DISPOSITION_SUPERVISOR_SCOPE')
        if self.capabilities is None:
            from capabilities import describe
            self.capabilities=describe(self.supervisor)
        self.manager=scoped_manager(self.service,self.supervisor,self.capabilities,deadline,[],journal_prefix='disposition-native'+('-'+self.config['targetRunId'] if self.config.get('rootBinding') else ''),engine_profile=self.config['profile'])
        return self.manager
    def phase(self,manager,binding,kind,witnesses):
        request={'ConfirmEnvironment':'confirm-','ActivateBinding':'activate-'}[kind]+binding
        key='command:'+OWNER+':'+request
        if self.service.commands.known(key):
            receipt=self.service.commands.replay(key)
            if receipt['status']!='COMMITTED':raise RuntimeError('P_DISPOSITION_PHASE_REJECTED')
            return receipt['result']
        # ADR008 permits these exact phases in RECOVERY_ONLY. The ordinary
        # v40-reference-1 extension is deliberately rejected in that mode.
        method={'ConfirmEnvironment':'reference-confirmation-basis','ActivateBinding':'reference-activation-basis'}[kind]
        basis=manager.kernel.rpc('supervisor',method,dict(binding=binding))
        from kernel_client import extension_wire
        packet=extension_wire(request,kind,'v40-original-disposition-1',basis['targetRef'],basis['payload'],basis['expectedVersions'],manager.deadline)
        receipt=self.service.commands.rpc(OWNER,'submit',dict(command=packet),witnesses)
        if receipt['status']!='COMMITTED':raise RuntimeError('P_DISPOSITION_PHASE_REJECTED:'+json.dumps(receipt))
        return receipt['result']
    def combination(self,phase,binding,deadline):
        """Finalize only the original installer's QUERY-only phase slot."""
        slot=self.config.get('runtimeProofSlot')
        if slot is None:self.wait('P_WAIT_DISPOSITION_QUERY_PHASE_DECLARATION');return False
        if slot.get('binding')!=binding or binding!=self.config['targetRunId']+':0' or slot.get('operation')!='PURCHASE_ORIGINAL_QUERY':raise RuntimeError('P_DISPOSITION_QUERY_PHASE_SLOT')
        if phase not in ('prepare','activate','consume'):raise ValueError('P_DISPOSITION_QUERY_PHASE')
        key='combination-'+phase
        if self.journal.get(key):return True
        s=self.service;request=self.journal.get(key+'-request')
        if request is None:
            basis=s.manager.kernel.rpc(OWNER,'reference-qualification-basis',dict(binding=binding,operation='PURCHASE_ORIGINAL_QUERY'))
            statement=dict(kind='COMBINATION_QUALIFIED',qualificationRef='as-original-query-dev-only',basis=basis,validFrom=self.now().strftime('%Y-%m-%dT%H:%M:%S.000Z'),validUntil=deadline,guarantees=[dict(name=n,state='SUPPORTED',evidenceRefs=['local-original-query-owned-runtime'],phases=['PREPARE','ACTIVATE','CONSUME']) for n in ('contextFence','managedCut','originalResult','sourceCondition')])
            request=self.latch(key+'-request',dict(version='agentos-authority-inbox/1',purpose='COMBINATION',deadline=deadline,installation=s.manager.image_lease_config,runId=s.profile['runId'],producerReport=s.message['reportDigest'],statement=statement))
        response=s.certification.poll('native-'+(self.config['targetRunId']+'-' if self.config.get('rootBinding') else '')+key,request)
        if response is None:self.wait('P_WAIT_DISPOSITION_QUERY_COMBINATION',phase=phase);return False
        if response['decision']!='APPROVE':raise RuntimeError('P_DISPOSITION_QUERY_PHASE_REJECTED')
        envelope=dict(statement=request['statement'],signature=response['qualificationSignature'])
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.config['issuerPublicKey'])).verify(bytes.fromhex(envelope['signature']),b'agentos-v40-combination/1\0'+canonical(envelope['statement']))
        path=self.root/('combination-proof-'+phase+'.json');raw=canonical(envelope)
        if path.exists():
            if path.read_bytes()!=raw:raise RuntimeError('P_DISPOSITION_QUERY_PHASE_ORIGINAL_CONFLICT')
        else:
            from purchase_authority import write_new
            write_new(path,envelope)
        config=json.loads(Path(s.manager.kernel.config).read_bytes());matches=[v for v in config['reference_qualifications'] if v.get('binding')==binding and v.get('operation')=='PURCHASE_ORIGINAL_QUERY']
        if len(matches)!=1 or {k:v for k,v in matches[0].items() if k not in ('manifest_sha256','manifest_path')}!={k:v for k,v in slot.items() if k not in ('manifest_sha256','manifest_path')}:raise RuntimeError('P_DISPOSITION_QUERY_PHASE_SLOT')
        matches[0].update(manifest_path=str(path),manifest_sha256=hashlib.sha256(raw).hexdigest())
        from controller_qualification import update_config
        update_config(s.manager.kernel,config);self.latch(key,True);return True
    def live_successor_declared(self,binding):
        return any(v.get('oldBinding')==binding and v.get('recoveryPurpose')=='ORIGINAL_DISPOSITION_LIVE_SDK_EXIT'
            for v in getattr(self.service,'profile',{}).get('nativeContinuation',{}).get('successors',[]))
    def pin_live_peer(self,run):
        if not self.live_successor_declared(run['binding']):return
        if getattr(self,'live_peer_pin',None) is None:
            from controller_lifecycle import WriterExit
            pin=WriterExit(self.journal.get('started')['pid'])
            if pin.creation_time!=self.journal.get('started')['creationTime']:
                pin.close();raise RuntimeError('P_DISPOSITION_LIVE_PEER_IDENTITY_CHANGED')
            self.live_peer_pin=pin
    def live_peer_running(self,run):
        if not self.live_successor_declared(run['binding']):return True
        pin=getattr(self,'live_peer_pin',None);backend=self.supervisor.processes.get(run['prepare'])
        observed=self.supervisor.observe(run['prepare']);started=self.journal.get('started')
        return (pin is not None and pin.api.WaitForSingleObject(pin.handle,0)==0x102
            and backend is not None and backend.poll() is None and observed.get('state')=='RUNNING'
            and observed.get('pid')==started['pid'] and observed.get('creationTime')==started['creationTime'])
    def close_live_peer(self):
        pin=getattr(self,'live_peer_pin',None)
        if pin is not None:pin.close();self.live_peer_pin=None
    def tick(self):
        if self.journal.get('completed'):return self.wait('P_DISPOSITION_COMPLETED',coverage=self.coverage())
        if self.journal.get('failure-intent'):return self.recover_failure()
        if self.journal.get('start-intent') and not self.journal.get('started'):return self.wait('P_WAIT_DISPOSITION_ORIGINAL_START')
        try:
            target=self.target()
            if target is None:return self.wait('P_WAIT_DISPOSITION_H09')
            deadline=self.horizon(target);original=self.journal.get('deadline')
            if original is None:self.latch('deadline',deadline)
            elif instant(deadline)<instant(original):raise RuntimeError('P_DISPOSITION_HORIZON_SHORTENED')
            else:deadline=original
            self.latch('target',target)
            return self.advance(target,deadline)
        except (RuntimeError,sqlite3.Error,KeyError,OSError,TimeoutError) as error:
            if self.journal.get('started') is not None:
                self.journal.put('failure-intent',dict(reason=str(error)));return self.recover_failure()
            return self.wait('P_WAIT_DISPOSITION_EVIDENCE',reason=str(error))
    def advance(self,target,deadline):
        manager=self.runtime(deadline);binding=target['binding'];rid='disposition-environment-'+binding
        manager.environment={rid:dict(bindingId=binding,prepareDispatchId=target['prepare'],environmentId='appcontainer-'+binding,profile='DEV_SYNTHETIC',notAfter=deadline)}
        if self.journal.get('prepared') is None:
            if not self.combination('prepare',binding,deadline):return self.service.status
            manager.kernel.rpc('supervisor','reference-release-purchase-prepare',dict(binding=binding,dispatch=target['prepare']))
            prepared=dict(binding=binding,manifest=target['manifest'],adapter=str(manager.supervisor.adapter))
            receipt=manager.supervisor.prepare(target['prepare'],prepared,manager.kernel.database)
            if receipt.get('state')!='PREPARED' or receipt.get('probe',{}).get('authorityError')!=5:raise RuntimeError('P_DISPOSITION_PREPARE_UNPROVEN')
            from purchase_start_reconciliation import record_prepare_projection
            record_prepare_projection(manager,prepared,target['prepare'],rid);self.latch('prepared',receipt);self.service.checkpoint('disposition-prepared')
        if self.journal.get('confirmed') is None:
            q=self.qualification;attest=dict(profileRef=self.config['profile']['profileRef'],receiptRef=ref(rid),coverageClass='HOSTED_OS',qualificationKey=q['key'],environmentDigest=q['environmentDigest'],policyDigest=q['policyDigest'])
            self.latch('confirmed',self.phase(manager,binding,'ConfirmEnvironment',{'environment':manager.environment,'engine-attestations':{'environment:'+binding:attest}}))
        if self.journal.get('activated') is None:
            if not self.combination('activate',binding,deadline):return self.service.status
            self.latch('activated',self.phase(manager,binding,'ActivateBinding',{'environment':manager.environment}))
        if not self.combination('consume',binding,deadline):return self.service.status
        run=dict(target,dispatch=self.journal.get('activated')['startDispatchId']);self.run=run
        if self.journal.get('started') is None:
            self.latch('start-intent',dict(binding=binding,dispatch=run['dispatch'],boot=dict(originalDisposition=self.config['attempt'])));self.service.checkpoint('disposition-start-intent')
            created=self.start_target(manager,run,deadline)
            if created.get('state')!='CREATED_SUSPENDED' or not created.get('pid'):return self.wait('P_WAIT_DISPOSITION_ORIGINAL_START')
            self.latch('started',created);self.service.checkpoint('disposition-started')
        if run['prepare'] not in manager.supervisor.processes:
            self.journal.put('failure-intent',dict(reason='NATIVE_OWNER_LOST'))
            return self.recover_failure()
        if self.journal.get('booted') is None:
            event=self.read_event(run,deadline)
            if event.get('event')!='booted' or str(event.get('pid'))!=str(self.journal.get('started')['pid']) or event.get('credentialInherited') is not False:raise RuntimeError('P_DISPOSITION_BOOT_UNPROVEN')
            self.latch('booted',event)
        if self.journal.get('loaded') is None:
            event=self.read_event(run,deadline)
            if not self.loaded(event):raise RuntimeError('P_DISPOSITION_SDK_UNPROVEN')
            self.latch('loaded',event)
        self.pin_live_peer(run)
        frame=self.journal.get('request')
        if frame is None:
            frame=self.read_event(run,deadline)
            if set(frame)!={'event','call','operation','request'} or frame['event']!='adapter-request' or frame['operation']!='OriginalDisposition' or frame['request']!={'attemptId':self.config['attempt']}:raise RuntimeError('P_DISPOSITION_PRIVATE_SCOPE')
            self.latch('request',frame)
            self.service.checkpoint('disposition-request')
        if self.journal.get('replied') is None:
            if not self.live_peer_running(run):
                self.latch('failure-intent',dict(reason='SDK_ONLY_LIVE_PARENT_EXIT'))
                return self.recover_failure()
            if self.journal.get('reply-intent'):return self.wait('P_WAIT_DISPOSITION_ORIGINAL_REPLY')
            # Host alone may advance the existing original paid QUERY. An
            # UNKNOWN original observation is delivered as UNKNOWN evidence.
            if self.service.journal.get('effect') is None:self.service.recover_effect()
            reply=manager.adapter_reply(run,frame,None)
            if reply.get('status')!='OBSERVED':raise RuntimeError('P_DISPOSITION_REPLY_REJECTED')
            checked_result(reply.get('result'),self.config['attempt'])
            self.latch('reply-intent',reply);self.service.checkpoint('disposition-reply-intent')
            manager.supervisor.respond(run['prepare'],reply);self.latch('replied',True)
        if self.journal.get('terminal') is None:
            terminal=self.read_event(run,deadline)
            if not checked_terminal(terminal,self.journal.get('reply-intent'),self.config['attempt']):raise RuntimeError('P_DISPOSITION_TERMINAL_UNPROVEN')
            self.latch('terminal',terminal);self.service.checkpoint('disposition-terminal-observed')
        receipt=manager.supervisor.wait_cleanup(run['prepare'])
        if not checked_receipt(receipt,self.journal.get('started'),finished=True):raise RuntimeError('P_DISPOSITION_EXIT_UNPROVEN')
        self.close_events();self.latch('exit',receipt);self.service.checkpoint('disposition-exited')
        snapshot=manager.observation(run,receipt,'EXITED','FINISHED')
        if snapshot['slotState']!='RELEASED':return self.wait('P_WAIT_DISPOSITION_EXIT_RELEASE')
        manager.supervisor.release_completed(run['prepare']);self.latch('completed',dict(receipt=receipt,snapshot=snapshot));self.service.checkpoint('disposition-completed')
        return self.wait('P_DISPOSITION_COMPLETED',coverage=self.coverage())
    def start_target(self,manager,run,deadline):
        """Persist the OS identity before any B observation can lose a reply."""
        from purchase_start_reconciliation import checkpoint_purchase_start,record_denied_start
        boot=dict(originalDisposition=self.config['attempt'])
        manager.recover_purchase_stops()
        witnesses={'environment':manager.environment,'artifacts':manager.witnesses()}
        claim=manager.kernel.rpc('supervisor','claim',dict(binding=run['binding'],dispatch=run['dispatch'],manifest=run['manifest']['manifestRef']['objectId'],configuration=dict(boot=boot,qualificationKey=self.capabilities['qualificationKey'])),witnesses)
        if claim.get('newStartAllowed') is not True:return claim
        def recheck():
            checkpoint_purchase_start(manager.supervisor,run)
            try:return manager.kernel.rpc('supervisor','recheck',dict(binding=run['binding'],dispatch=run['dispatch']),witnesses) is True
            except RuntimeError as error:
                if str(error)!='HOST:COMBINATION_UNSUPPORTED':raise
                record_denied_start(manager.supervisor,run);return False
        from start_guard import bind as bind_start_guard
        bind_start_guard(recheck,manager.kernel,run,witnesses,boot)
        created=manager.supervisor.start(run['prepare'],boot,recheck,start_dispatch=run['dispatch'],adapter_binding=ref(run['binding']),adapter_profile=self.config['profile']['profileRef'],adapter_deadline=time.monotonic()+max(0,(instant(deadline)-self.now()).total_seconds()),adapter_context=dict(contextManifestRef=run['manifest']['manifestRef'],contextEpoch=run['manifest']['value'].get('contextEpoch','0')))
        if created.get('state')!='CREATED_SUSPENDED' or not created.get('pid'):return created
        self.latch('started',created)
        manager.observation(run,created,'RUNNING')
        def project():
            original=manager.kernel.rpc('supervisor','adapter-original-disposition',dict(binding=run['binding'],dispatch=run['dispatch'],attempt=self.config['attempt']),witnesses,timeout=5)
            return original.get('attemptRef')==ref(self.config['attempt'])
        manager.supervisor.authorize_projection(run['prepare'],project)
        return created
    def loaded(self,event):
        if not isinstance(event,dict) or event.get('event')!='native-loaded' or event.get('engineNamespace')!='agentscope/python':return False
        sources=event.get('sources',{});expected={row['path']:row['sha256'] for row in self.image_manifest['files']};image=Path(self.config['image']).resolve()
        if not {'Agent','Toolkit','ChatModelBase'}<=sources.keys():return False
        for name in ('Agent','Toolkit','ChatModelBase'):
            row=sources[name];path=Path(row['path']).resolve()
            if not path.is_relative_to(image) or expected.get(path.relative_to(image).as_posix())!=row['sha256'] or hashlib.sha256(path.read_bytes()).hexdigest()!=row['sha256']:return False
        return True
    def stop_original(self,dispatch):
        run=getattr(self,'run',None)
        if run is None or dispatch!=run['prepare']:raise RuntimeError('P_DISPOSITION_ORIGINAL_DISPATCH_REQUIRED')
        observed=self.supervisor.observe(dispatch)
        if not checked_receipt(observed,self.journal.get('started')):self.supervisor.stop(dispatch,'disposition-stop-'+run['dispatch'])
        receipt=self.supervisor.wait_cleanup(dispatch)
        process=self.supervisor.processes.get(dispatch)
        if process is not None:process.wait(timeout=5)
        return receipt
    def read_event(self,run,deadline):
        if self.events is None:
            from purchase_worker_events import PurchaseWorkerEvents
            self.events=(self.event_reader_factory or PurchaseWorkerEvents)(self.supervisor,run['prepare'],deadline,self.stop_original)
        from purchase_worker_events import PurchaseWorkerEventError
        try:return self.events.read(self.journal.get('deadline'))
        except PurchaseWorkerEventError as error:
            self.journal.put('reader-error',dict(code=error.code,detail=error.detail,owner=error.owner,dispatch=error.dispatch,originalDeadline=error.original_deadline,pendingFrames=list(self.events.pending_frames)))
            raise
    def close_events(self):
        if self.events is None:return
        receipt=self.events.close()
        if self.events.reader_alive or not checked_receipt(receipt,self.journal.get('started')):raise RuntimeError('P_DISPOSITION_READER_CLEANUP_UNPROVEN')
    def recover_failure(self):
        started=self.journal.get('started');target=self.journal.get('target')
        if started is None or target is None:return self.wait('P_WAIT_DISPOSITION_ORIGINAL_START')
        try:
            manager=self.runtime(self.journal.get('deadline'));self.run=dict(target,dispatch=self.journal.get('activated')['startDispatchId'])
            receipt=self.journal.get('failure-cleanup')
            original_exit=self.journal.get('exit')
            if original_exit is not None:
                if not checked_receipt(original_exit,started) or receipt is not None and receipt!=original_exit:raise RuntimeError('P_DISPOSITION_ORIGINAL_EXIT_CONFLICT')
                receipt=original_exit
                if self.journal.get('failure-cleanup') is None:self.latch('failure-cleanup',receipt)
            if receipt is None:
                receipt=self.stop_original(self.run['prepare']);self.close_events()
                if not checked_receipt(receipt,started):raise RuntimeError('P_DISPOSITION_FAILED_EXIT_UNPROVEN')
                self.latch('failure-cleanup',receipt)
            finished=(checked_receipt(receipt,started,finished=True)
                and checked_terminal(self.journal.get('terminal'),self.journal.get('reply-intent'),self.config['attempt']))
            head=manager.observation(self.run,receipt,'EXITED','FINISHED' if finished else 'FAILED')
            if head['slotState']!='RELEASED':raise RuntimeError('P_DISPOSITION_FAILED_RELEASE_UNPROVEN')
            manager.supervisor.release_completed(self.run['prepare']);self.latch('failed-exit',dict(receipt=receipt,snapshot=head))
            return self.wait('P_DISPOSITION_ORIGINAL_EXIT_RECONCILED' if finished else 'P_DISPOSITION_SDK_FAILED',original=self.journal.get('failure-intent'),fees='ORIGINAL_LEDGER_UNCHANGED')
        except (RuntimeError,TimeoutError,OSError) as error:return self.wait('P_WAIT_DISPOSITION_FAILED_EXIT',reason=str(error))
    def descriptor(self):
        return dict(version='purchase-native-runtime/1',root=str(self.root),database=str(self.root/'supervisor/supervisor.db'),image=self.config.get('image'),target=self.journal.get('target'),started=self.journal.get('started'),exit=self.journal.get('exit'),terminalObserved=self.journal.get('terminal') is not None,completed=self.journal.get('completed'),failedExit=self.journal.get('failed-exit'),coverage=self.coverage())
    def close(self):
        self.close_live_peer()
        if self.journal.get('started') and not self.journal.get('completed') and not self.journal.get('failed-exit'):
            self.journal.put('failure-intent',dict(reason='SERVICE_CLOSED'));self.recover_failure()
        if self.owns_supervisor and self.supervisor is not None:self.supervisor.close();self.supervisor=None;self.manager=None
