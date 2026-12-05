"""Bounded normal-Service P SDK successor, after a real committed H08/H09.

No legacy Binding revival, EXECUTE resend, probe import, or qualification signer.
Installer/legacy-stop integration and QUERY phase rotation remain explicit gates.

Input is the original installed PurchaseService.profile['nativeRecovery']:
continuationId, oldBinding, targetRunId, profile, qualification, projection,
artifactRefs. The fixed target is independently read from B, never accepted as
a caller-supplied H09 receipt. A declaration alone is not a qualification.

This module is NOT_INTEGRATED: the installer must predeclare the query slot,
profile and P permissions, and the controller must checkpoint/qualify this
Supervisor's real database before adding its failure cuts. Missing legacy P
stop witnesses are not manufactured here. QUERY phase rotation preserves the
same Work revision; its original recovery horizon never renews EXECUTE authority.
"""
from contextlib import closing
from datetime import datetime,timedelta,timezone
from pathlib import Path
import hashlib,json,sqlite3
from kernel_client import canonical,ref,wire
from purchase_authority import reference_slots_compatible,write_new

OWNER='logical:purchase-owner'
OPERATION='PURCHASE_ORIGINAL_QUERY'

def digest(value):return hashlib.sha256(canonical(value)).hexdigest()

def instant(value):
    try:
        if not isinstance(value,str) or len(value)!=24 or not value.isascii():raise ValueError()
        parsed=datetime.strptime(value,'%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=timezone.utc)
        if parsed.year<1970 or parsed.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'!=value:raise ValueError()
        return parsed
    except (ValueError,TypeError):raise RuntimeError('P_NATIVE_HORIZON_INVALID') from None

def native_facade(service,supervisor,config,capabilities,deadline):
    """Reuse the ordinary managed OS/adapter path with a fixed P authority scope."""
    from managed import Managed
    from hetero_managed import typed
    class Kernel:
        database=service.manager.kernel.database
        def start_guard_request(self,role,args,witnesses):
            if role not in ('operator','supervisor','artifact'):raise RuntimeError('P_NATIVE_ROLE_SCOPE')
            return service.manager.kernel.start_guard_request(OWNER,args,witnesses)
        def rpc(self,role,method,args=None,witnesses=None,**options):
            if role not in ('operator','supervisor','artifact'):raise RuntimeError('P_NATIVE_ROLE_SCOPE')
            return service.commands.rpc(OWNER,method,args,witnesses,**options)
        def submit(self,role,name,kind,payload,versions,deadline,witnesses=None):
            command=wire('purchase-native-'+name,kind,payload,versions,deadline)
            receipt=self.rpc(role,'submit',dict(command=command),witnesses)
            if receipt['status']!='COMMITTED':raise RuntimeError('P_NATIVE_COMMAND_REJECTED')
            return receipt['result']
    class Native(Managed):
        def __init__(self):
            self.kernel=Kernel();self.supervisor=supervisor;self.profile=config['profile']
            self.capabilities=capabilities;self.deadline=deadline;self.environment={}
            self.work_id='p';self.purpose='synthetic-purchase-s2';self.engine_build=self.profile['hostBuild']['hex']
        def witnesses(self,names=None):
            return {entry['objectId']:service.manager.artifacts.witness(entry['objectId']) for entry in config.get('artifactRefs',[])}
        def command(self,role,name,kind,payload,entries=None,witnesses=None):
            if kind=='ObserveRun':
                for value in witnesses['runs'].values():
                    value.update(engineNamespace=self.profile['engineNamespace'],profileDigest=typed('ENGINE_PROFILE',self.profile),deploymentRef=self.profile['deploymentRef'],coverageClass='HOSTED_OS',runtimeInstance=payload['bindingRef']['objectId'],nativeSession='purchase-original-disposition',nativeInvocation=value['nativeRef']['objectId'],sourceGeneration='1')
                if payload['observation']=='EXITED':
                    packet=service.journal.get('native-exit-packet')
                    if packet is None:
                        command=wire('purchase-native-'+name,kind,payload,self.versions(**(entries or {})),self.deadline)
                        packet=service.journal.put('native-exit-packet',dict(command=command,witnesses=witnesses))
                    receipt=self.supervisor.submit_stop_observation(self.kernel.rpc,value['startDispatchId'],role,packet['command'],packet['witnesses'])
                    if receipt['status']!='COMMITTED':raise RuntimeError('P_NATIVE_EXIT_REJECTED')
                    return receipt['result']
            return super().command(role,'purchase-native-'+name,kind,payload,entries,witnesses)
    return Native()

class PurchaseNativeRecovery:
    def __init__(self,service,*,supervisor=None,capabilities=None,image_manifest=None):
        self.service=service;self.config=service.profile.get('nativeRecovery');self.supervisor=supervisor
        self.capabilities=capabilities;self.image_manifest=image_manifest;self.facade=None;self.owns_supervisor=supervisor is None;self.deadline=None
        self.root=service.root/'native-recovery';self.root.mkdir(exist_ok=True)
    def wait(self,state,**details):
        self.service.status=dict(state=state,**details);return self.service.status
    def target(self):
        """Read the original committed target and receipt in one B snapshot."""
        config=self.config
        if not config:return None
        target=config['targetRunId']+':0';old=config['oldBinding'];link=config['continuationId']
        with closing(sqlite3.connect(Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            row=db.execute("SELECT r.body,b.prepare_dispatch FROM continuation_records r JOIN continuation_targets t ON t.tenant_id=r.tenant_id AND t.domain_id=r.domain_id AND t.link_id=r.continuation_id JOIN run_bindings b ON b.tenant_id=t.tenant_id AND b.domain_id=t.domain_id AND b.binding_id=t.new_binding_id WHERE r.tenant_id='t' AND r.domain_id='d' AND r.continuation_id=? AND r.state='COMMITTED' AND t.old_binding_id=? AND t.new_binding_id=? AND b.work_id='p'",(link,old,target)).fetchone()
            if row is None:return None
            manifest=json.loads(row[0]);profile=config['profile']
            if manifest.get('workRef')!=ref('p') or manifest.get('oldBindingRef')!=ref(old) or manifest.get('targetProfileRef')!=profile['profileRef'] or manifest.get('targetDeploymentRef')!=profile['deploymentRef']:return None
            fact=None
            for body, in db.execute("SELECT body FROM facts WHERE tenant_id='t' AND domain_id='d' AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='CommitContinuation'"):
                item=json.loads(body);command=item['command'];receipt=item['result']
                if (command.get('targetRef')==ref('p') and command['payload'].get('continuationRef')==ref(link) and command['payload'].get('targetRunId')==config['targetRunId'] and receipt.get('status')=='COMMITTED' and receipt.get('result',{}).get('newBindingRef')==ref(target) and receipt['result'].get('prepareDispatchId')==row[1]):fact=item;break
            if fact is None:return None
            original=db.execute("SELECT action_id,binding_id FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute'").fetchone()
            if original!=('p-action',old):return None
            predecessor=db.execute("SELECT admission,desired_mode FROM run_bindings WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(old,)).fetchone()
            run=db.execute("SELECT slot_state FROM runtime_run_heads WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(old,)).fetchone()
            if predecessor!=('RETIRED','STOP') or run!=('RELEASED',):return dict(waitOldExit=True)
            return dict(binding=target,prepare=row[1],manifest=config['projection'],h09Sha256=digest(fact))
    def horizon(self,target):
        """Original query_terms window, H09 and currently adopted qualifications."""
        with closing(sqlite3.connect(Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            row=db.execute("SELECT json_extract(CAST(body AS TEXT),'$.admittedAt') FROM facts WHERE tenant_id='t' AND domain_id='d' AND principal='purchase-owner' AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(body AS TEXT),'$.command.payload.actionRef.objectId')='p-action' AND json_extract(CAST(body AS TEXT),'$.command.payload.attemptId')='p-execute' AND json_extract(CAST(body AS TEXT),'$.command.payload.purpose')='EXECUTE' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1").fetchone()
            if row is None:raise RuntimeError('P_NATIVE_ORIGINAL_QUERY_WINDOW_REQUIRED')
            # This is purchase_s2::query_terms' floor(original T2) + 180s,
            # not now+180, a renewed SendGrant, or a Source absence assertion.
            try:until=(instant(row[0]).replace(microsecond=0)+timedelta(seconds=180)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            except OverflowError:raise RuntimeError('P_NATIVE_HORIZON_INVALID') from None
            bounds=[until]
            row=db.execute("SELECT body FROM continuation_records WHERE tenant_id='t' AND domain_id='d' AND continuation_id=? AND state='COMMITTED'",(self.config['continuationId'],)).fetchone()
            if row is None:raise RuntimeError('P_NATIVE_H09_WINDOW_REQUIRED')
            bounds.append(json.loads(row[0])['validUntil'])
            # Use B's adopted, unwithdrawn head, never caller-supplied q.validUntil.
            row=db.execute("SELECT q.body,b.adopted_revision,h.revision,h.withdrawn,h.qualification_id,b.qualification_id,p.body FROM engine_binding_profiles b JOIN engine_profiles p ON p.tenant_id=b.tenant_id AND p.domain_id=b.domain_id AND p.profile_id=b.profile_id JOIN engine_qualification_records q ON q.tenant_id=b.tenant_id AND q.domain_id=b.domain_id AND q.qualification_id=b.qualification_id JOIN engine_qualification_heads h ON h.tenant_id=b.tenant_id AND h.domain_id=b.domain_id AND h.deployment_id=json_extract(CAST(p.body AS TEXT),'$.deploymentRef.objectId') AND h.scope_id=json_extract(CAST(q.body AS TEXT),'$.scopeRef.objectId') WHERE b.tenant_id='t' AND b.domain_id='d' AND b.binding_id=?",(target['binding'],)).fetchone()
            if row is None or row[1]!=row[2] or row[3]!=0 or row[4]!=row[5]:raise RuntimeError('P_NATIVE_CURRENT_QUALIFICATION_REQUIRED')
            qualification=json.loads(row[0]);profile=json.loads(row[6])
            if profile!=self.config['profile'] or qualification['key']!=self.config['qualification']['key']:raise RuntimeError('P_NATIVE_CURRENT_QUALIFICATION_REQUIRED')
            bounds.append(qualification['validUntil'])
            generation=db.execute("SELECT writer_generation FROM domain_state WHERE tenant_id='t' AND domain_id='d'").fetchone()
            if generation is None:raise RuntimeError('P_NATIVE_CURRENT_QUALIFICATION_REQUIRED')
            if int(generation[0])>1:
                current=db.execute("SELECT not_after FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 ORDER BY rowid DESC LIMIT 1",(generation[0],)).fetchone()
                if current is None:raise RuntimeError('P_NATIVE_CURRENT_QUALIFICATION_REQUIRED')
                bounds.append(current[0])
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_bindings'").fetchone()
            original_query=self.service.journal.get('original-query')
            if exists:
                windows=db.execute("SELECT r.expires_at,r.recovery_id,q.task_id FROM recovery_bindings r JOIN recovery_query_tasks q ON q.tenant_id=r.tenant_id AND q.domain_id=r.domain_id AND q.recovery_id=r.recovery_id AND q.task_id=r.query_task_id JOIN obligations o ON o.tenant_id=r.tenant_id AND o.domain_id=r.domain_id AND o.obligation_id=r.obligation_id WHERE r.tenant_id='t' AND r.domain_id='d' AND r.action_id='p-action' AND r.owner='purchase-owner' AND o.owner=r.owner AND o.work_id='p' AND r.fenced=0").fetchall()
                if original_query is not None:
                    windows=[row for row in windows if row[1]==original_query['binding']['objectId'] and row[2]==original_query['task']]
                    if len(windows)!=1:raise RuntimeError('P_NATIVE_ORIGINAL_QUERY_WINDOW_REQUIRED')
                bounds.extend(row[0] for row in windows)
            elif original_query is not None:raise RuntimeError('P_NATIVE_ORIGINAL_QUERY_WINDOW_REQUIRED')
            for value in bounds:instant(value)
            return min(bounds)
    def qualify(self,phase,binding):
        service=self.service;key='native-combination-'+phase+'-request';request=service.journal.get(key)
        basis=service.manager.kernel.rpc(OWNER,'reference-qualification-basis',dict(binding=binding,operation=OPERATION))
        if request is None:
            valid_from=(datetime.now(timezone.utc)-timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            statement=dict(kind='COMBINATION_QUALIFIED',qualificationRef='standing-native-original-dev-only',basis=basis,validFrom=valid_from,validUntil=self.deadline,guarantees=[dict(name='originalResult',state='SUPPORTED',evidenceRefs=['original-purchase-sdk'],phases=['PREPARE','ACTIVATE','CONSUME'])])
            request=service.journal.put(key,dict(version='agentos-authority-inbox/1',purpose='COMBINATION',deadline=self.deadline,installation=service.manager.image_lease_config,runId=service.profile['runId'],producerReport=service.message['reportDigest'],statement=statement))
        if request['statement']['basis']!=basis:self.wait('P_WAIT_NATIVE_COMBINATION_STALE',phase=phase);return False
        response=service.certification.poll('native-combination-'+phase,request)
        if response is None or response['decision']!='APPROVE':self.wait('P_WAIT_NATIVE_COMBINATION',phase=phase);return False
        envelope=dict(statement=request['statement'],signature=response['qualificationSignature'])
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(service.profile['qualificationIssuer'])).verify(bytes.fromhex(envelope['signature']),b'agentos-v40-combination/1\0'+canonical(envelope['statement']))
        config=json.loads(Path(service.manager.kernel.config).read_bytes());previous=config.get('reference_qualifications',[])
        slots=[index for index,value in enumerate(previous) if value['binding']==binding and value['operation']==OPERATION]
        if len(slots)!=1 or previous[slots[0]]['issuer_public_key_hex']!=service.profile['qualificationIssuer']:
            self.wait('P_WAIT_NATIVE_INSTALLATION',phase=phase);return False
        path=self.root/('combination-proof-'+phase+'.json')
        if path.exists():
            if json.loads(path.read_bytes())!=envelope:raise RuntimeError('P_NATIVE_QUALIFICATION_CONFLICT')
        else:write_new(path,envelope)
        updated=json.loads(canonical(previous));updated[slots[0]].update(manifest_path=str(path),manifest_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        if not reference_slots_compatible(previous,updated):
            self.wait('P_WAIT_NATIVE_QUERY_PHASE_POLICY',phase=phase);return False
        if updated!=previous:
            from controller_qualification import update_config
            config['reference_qualifications']=updated;update_config(service.manager.kernel,config)
        return True
    def phase(self,manager,binding,kind,witnesses):
        """A lost phase receipt must replay its original versions before new reads."""
        prefix={'ConfirmEnvironment':'confirm-','ActivateBinding':'activate-'}[kind]
        key='command:'+OWNER+':'+prefix+binding
        if self.service.commands.known(key):
            receipt=self.service.commands.replay(key)
            if receipt['status']!='COMMITTED':raise RuntimeError('P_NATIVE_PHASE_REJECTED')
            return receipt['result']
        from purchase_start_reconciliation import submit_reference_phase
        return submit_reference_phase(manager,binding,kind,witnesses)
    def runtime(self):
        if self.facade is not None:return self.facade
        config=self.config;service=self.service;image=Path(service.profile['image']).resolve()
        if config['profile']['engineNamespace']!='openjiuwen/python' or str(image) not in service.manager.image_leases:raise RuntimeError('P_NATIVE_IMAGE_SCOPE')
        if self.image_manifest is None:
            from capabilities import registered_image
            self.image_manifest=registered_image('openjiuwen/python')
            if Path(self.image_manifest['image']).resolve()!=image:raise RuntimeError('P_NATIVE_IMAGE_SCOPE')
        if self.supervisor is None:
            from supervisor import Supervisor
            self.supervisor=Supervisor(self.root/'supervisor',image,recovery_rpc=lambda role,method,args=None,witnesses=None,**options:service.commands.rpc(OWNER,method,args,witnesses,**options))
        if self.capabilities is None:
            from capabilities import describe
            self.capabilities=describe(self.supervisor)
        self.facade=native_facade(service,self.supervisor,config,self.capabilities,self.deadline);return self.facade
    def fail(self,run,reason):
        self.supervisor.stop(run['prepare'],reason);raise RuntimeError(reason)
    def loaded(self,event):
        sources=event.get('sources',{});expected={item['path']:item['sha256'] for item in self.image_manifest['files']};image=Path(self.service.profile['image']).resolve()
        if not {'AgentCoreHandler','Runner','ReActAgent'}<=sources.keys():return False
        for name in ('AgentCoreHandler','Runner','ReActAgent'):
            row=sources[name];path=Path(row['path']).resolve()
            if not path.is_relative_to(image) or expected.get(path.relative_to(image).as_posix())!=row['sha256'] or hashlib.sha256(path.read_bytes()).hexdigest()!=row['sha256']:return False
        return True
    def tick(self):
        service=self.service;journal=service.journal
        if journal.get('native-completed'):return self.wait('P_NATIVE_RECOVERY_COMPLETED')
        target=self.target()
        if target is None:return self.wait('P_WAIT_NATIVE_TARGET')
        if target.get('waitOldExit'):return self.wait('P_WAIT_NATIVE_OLD_EXIT')
        try:
            current=self.horizon(target);pinned=journal.get('native-query-deadline')
            if pinned is not None and current<pinned:raise RuntimeError('P_NATIVE_HORIZON_SHORTENED')
            self.deadline=pinned or journal.put('native-query-deadline',current)
            if instant(self.deadline)<=datetime.now(timezone.utc):raise RuntimeError('P_NATIVE_QUERY_WINDOW_EXPIRED')
        except (RuntimeError,sqlite3.Error,KeyError) as error:
            if self.supervisor is not None and target['prepare'] in self.supervisor.processes:self.supervisor.stop(target['prepare'],'native-horizon-unavailable')
            return self.wait('P_WAIT_NATIVE_HORIZON',reason=str(error))
        previous=journal.get('native-target')
        if previous is not None and previous!=target:raise RuntimeError('P_NATIVE_TARGET_CHANGED')
        if previous is None:journal.put('native-target',target)
        if not journal.get('native-prepared') and not self.qualify('prepare',target['binding']):return service.status
        manager=self.runtime();run=dict(target)
        receipt_id='native-environment-'+run['binding']
        manager.environment={receipt_id:dict(bindingId=run['binding'],prepareDispatchId=run['prepare'],environmentId=receipt_id,profile='DEV_SYNTHETIC',notAfter=self.deadline)}
        if not journal.get('native-prepared'):
            from purchase_start_reconciliation import record_prepare_projection
            manager.kernel.rpc('supervisor','reference-release-purchase-prepare',dict(binding=run['binding'],dispatch=run['prepare']))
            prepared=dict(binding=run['binding'],manifest=run['manifest'],adapter=str(manager.supervisor.adapter))
            receipt=manager.supervisor.prepare(run['prepare'],prepared,manager.kernel.database)
            if receipt.get('state')!='PREPARED' or receipt.get('probe',{}).get('authorityError')!=5:self.fail(run,'P_NATIVE_PREPARE_UNPROVEN')
            record_prepare_projection(manager,prepared,run['prepare'],receipt_id);journal.put('native-prepared',receipt)
        qualification=self.config['qualification']
        if not journal.get('native-confirmed'):
            witness=dict(profileRef=self.config['profile']['profileRef'],receiptRef=ref(receipt_id),coverageClass='HOSTED_OS',qualificationKey=qualification['key'],environmentDigest=qualification['environmentDigest'],policyDigest=qualification['policyDigest'])
            journal.put('native-confirmed',self.phase(manager,run['binding'],'ConfirmEnvironment',{'environment':manager.environment,'engine-attestations':{'environment:'+run['binding']:witness}}))
        if not journal.get('native-activated'):
            known=self.service.commands.known('command:'+OWNER+':activate-'+run['binding'])
            if not known and not self.qualify('activate',run['binding']):return service.status
            journal.put('native-activated',self.phase(manager,run['binding'],'ActivateBinding',{'environment':manager.environment}))
        run['dispatch']=journal.get('native-activated')['startDispatchId']
        if not journal.get('native-start-result'):
            if journal.get('native-start-intent'):return self.wait('P_WAIT_NATIVE_START_ORIGINAL')
            if not self.qualify('consume',run['binding']):return service.status
            journal.put('native-start-intent',dict(binding=run['binding'],dispatch=run['dispatch']))
            created=manager.start(run,dict(originalDisposition='p-execute'))
            if created.get('state')!='CREATED_SUSPENDED' or not created.get('pid'):return self.wait('P_WAIT_NATIVE_START_ORIGINAL')
            journal.put('native-start-result',created)
        if run['prepare'] not in manager.supervisor.processes:return self.wait('P_WAIT_NATIVE_OLD_EXIT',reason='NATIVE_OWNER_LOST')
        if not journal.get('native-booted'):
            booted=manager.supervisor.read_event(run['prepare'])
            if not isinstance(booted,dict) or booted.get('event')!='booted' or str(booted.get('pid'))!=str(journal.get('native-start-result')['pid']) or booted.get('credentialInherited') is not False:self.fail(run,'P_NATIVE_BOOT_UNPROVEN')
            journal.put('native-booted',booted)
        if not journal.get('native-loaded'):
            loaded=manager.supervisor.read_event(run['prepare'])
            if not isinstance(loaded,dict) or loaded.get('event')!='native-loaded' or not self.loaded(loaded):self.fail(run,'P_NATIVE_SDK_UNPROVEN')
            journal.put('native-loaded',loaded)
        frame=journal.get('native-request')
        if frame is None:
            frame=manager.supervisor.read_event(run['prepare'])
            if not isinstance(frame,dict) or set(frame)!={'event','call','operation','request'} or frame['event']!='adapter-request' or frame['operation']!='OriginalDisposition' or frame['request']!={'attemptId':'p-execute'}:self.fail(run,'P_NATIVE_ORIGINAL_SCOPE')
            journal.put('native-request',frame)
        if not journal.get('native-replied'):
            if journal.get('native-reply-intent'):return self.wait('P_WAIT_NATIVE_REPLY_ORIGINAL')
            if journal.get('effect') is None and not service.recover_effect():return service.status
            reply=manager.adapter_reply(run,frame,None)
            result=reply.get('result',{})
            if reply.get('status')!='OBSERVED' or result.get('actionRef')!=ref('p-action') or result.get('attemptRef')!=ref('p-execute') or result.get('effectKnowledge')!='CONFIRMED' or not isinstance(result.get('originalQueries'),list):self.fail(run,'P_NATIVE_ORIGINAL_UNPROVEN')
            journal.put('native-reply-intent',reply);manager.supervisor.respond(run['prepare'],reply);journal.put('native-replied',True)
        terminal=journal.get('native-terminal')
        if terminal is None:
            terminal=manager.supervisor.read_event(run['prepare'])
            if terminal!=dict(event='finished',result=journal.get('native-reply-intent')['result'],nativeSession='original-disposition',authority='ORIGINAL_OBSERVED'):self.fail(run,'P_NATIVE_TERMINAL_UNPROVEN')
            journal.put('native-terminal',terminal)
        receipt=manager.supervisor.wait_cleanup(run['prepare'])
        if receipt.get('state')!='EXITED' or receipt.get('exitCode')!=0 or not receipt.get('jobZeroActive') or not receipt.get('cleanupComplete') or receipt.get('activeProcesses')!=0 or str(receipt.get('pid'))!=str(journal.get('native-start-result')['pid']) or receipt.get('creationTime')!=journal.get('native-start-result')['creationTime']:self.fail(run,'P_NATIVE_EXIT_UNPROVEN')
        snapshot=manager.observation(run,receipt,'EXITED','FINISHED')
        if snapshot['slotState']!='RELEASED':return self.wait('P_WAIT_NATIVE_OLD_EXIT')
        manager.supervisor.release_completed(run['prepare']);journal.put('native-completed',dict(receipt=receipt,snapshot=snapshot))
        return self.wait('P_NATIVE_RECOVERY_COMPLETED')
    def close(self):
        if self.owns_supervisor and self.supervisor is not None:
            self.supervisor.close();self.supervisor=None;self.facade=None
