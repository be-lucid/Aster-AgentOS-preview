"""Normal R5鈫扨 owner transitions over the existing purchase implementation.

Only accepted B originals enter the mailbox. Authority inboxes remain external.
Each pipe visit consumes at most one available frame; unknown sends are held.
This entry does not assert cold-parent or production qualification evidence.
"""
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
from queue import Empty
import json,os,sqlite3,time
from kernel_client import canonical,ref,ROOT
from purchase_service import PurchaseService,OwnedPipe,P,PA,CERT,D,h
from purchase_workflow_service import PurchaseWorkflowSession,PurchaseKernel
from purchase_worker_events import PurchaseWorkerEvents
from cooperative_supervisor import CooperativeSupervisor
from controller_handoff import AcceptedHandoff
from purchase_authority import AuthorityInbox
from services_purchase_io import OriginalPurchasePipe,PendingPurchaseFrame,original_reply


class Pending(Exception):pass


class PollingPurchaseEvents(PurchaseWorkerEvents):
    def read(self,original_deadline):
        if original_deadline!=self.original_deadline:raise self.error('P_SDK_DEADLINE_CHANGED')
        with self.condition:
            if self.closing:raise self.error('P_SDK_EVENTS_CLOSED')
            if self.timeout_error is not None:raise self.timeout_error
            if min(self.monotonic_deadline-time.monotonic(),(self.deadline-datetime.now(timezone.utc)).total_seconds())<=0:
                raise self.error('P_SDK_ORIGINAL_DEADLINE')
            key=getattr(self,'original_key',None)
            if key is not None and key in getattr(self,'original_frames',{}):return json.loads(self.original_frames[key])
            if self.frames:
                event=self.frames.popleft();self.condition.notify_all()
                key=getattr(self,'original_key',None)
                if key is not None:
                    if not hasattr(self,'original_frames'):self.original_frames={}
                    self.original_frames[key]=canonical(event)
                return event
            if self.terminal is not None:raise self.terminal
            raise Pending()


class CooperativePurchaseWorkflow(PurchaseWorkflowSession):
    def close(self):
        from services_purchase_prepared import stop_original
        stop_original(self)
        return super().close()

    def read_event(self):
        journal=self.service.journal
        key=next((name for name in ('sdk-booted','sdk-materials','sdk-loaded','sdk-candidate','sdk-barrier','sdk-terminal') if journal.get(name) is None),None)
        if key is None:raise RuntimeError('P_SDK_NO_PENDING_ORIGINAL_EVENT')
        self.event_stream().original_key=key
        return super().read_event()

    def reply_original(self,run,reply,*,fresh):
        if original_reply(self.supervisor,run['prepare'],reply)=='SENT':return True
        # A complete original terminal frame proves receipt even when the
        # return from the original host write was lost. Never resend UNKNOWN.
        event=self.read_event()
        expected=dict(event='finished',result=reply['result'],nativeSession='purchase-workflow',authority='ORIGINAL_OBSERVED',application='purchase-workflow')
        if event!=expected:self.fail('SDK_TERMINAL_CHANGED',event)
        self.latch('sdk-terminal',event)
        return True

    def prepare_receipt(self,run,prepared):
        self.begin_prepare(run,prepared)
        receipt=self.poll_prepare(run)
        return receipt if receipt['state'] in ('PREPARED','FAILED') else None

    def begin_prepare(self,run,prepared):
        from services_purchase_partial import begin_original
        return begin_original(self,run,prepared)

    def poll_prepare(self,run):
        receipt=self.manager.supervisor.poll_prepare(run['prepare'])
        if receipt['state']=='PREPARED' and self.service.journal.get('normal-prepare-observed') is None:self.service.journal.put('normal-prepare-observed',receipt)
        return receipt

    def runtime(self,inputs,descriptors):
        if self.supervisor is None:
            s=self.service;image=Path(s.profile['image']).resolve()
            self.supervisor=CooperativeSupervisor(self.root/'supervisor',image,recovery_rpc=PurchaseKernel(s).rpc,image_lease=s.manager.image_leases[str(image)])
        return super().runtime(inputs,descriptors)

    def start(self):
        s=self.service;j=s.journal
        if j.get('sdk-started') is not None:return True
        if not all(j.get(key) for key in ('activated','reserved','certified','qualified-consume')):return False
        if self.manager is None and not self.prepare():return False
        inputs=j.get('sdk-inputs');run=j.get('sdk-run')
        if run is None:
            with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                row=db.execute("SELECT admission,desired_mode,activation_dispatch,prepare_dispatch,environment_ref,body FROM run_bindings WHERE tenant_id='t' AND domain_id='d' AND binding_id='p-run:0' AND work_id='p'").fetchone()
            if row is None or row[:2]!=('ACTIVE','RUN') or row[3]!=self.run['prepare'] or row[4]!='synthetic-env' or json.loads(row[5]).get('environmentNotAfter')!=inputs['deadline']:raise RuntimeError('SDK_ORIGINAL_BINDING_REQUIRED')
            run=self.latch('sdk-run',dict(self.run,dispatch=row[2]))
        manager=self.manager;witnesses=dict(environment=manager.environment,artifacts=manager.witnesses())
        if j.get('sdk-start-intent') is None:
            from purchase_start_reconciliation import checkpoint_purchase_start
            checkpoint_purchase_start(manager.supervisor,run)
            self.latch('sdk-start-intent',dict(binding=run['binding'],dispatch=run['dispatch'],bootSha256=h(inputs['boot'])))
            claim=manager.kernel.rpc('supervisor','claim',dict(binding=run['binding'],dispatch=run['dispatch'],manifest=run['manifest']['manifestRef']['objectId'],configuration=dict(boot=inputs['boot'],qualificationKey=self.capabilities['qualificationKey'])),witnesses)
            if claim.get('newStartAllowed') is not True:raise RuntimeError('P_ORIGINAL_START_UNKNOWN')
            def recheck():
                checkpoint_purchase_start(manager.supervisor,run)
                return manager.kernel.rpc('supervisor','recheck',dict(binding=run['binding'],dispatch=run['dispatch']),witnesses) is True
            remaining=max(0,(datetime.fromisoformat(inputs['deadline'].replace('Z','+00:00'))-datetime.now(timezone.utc)).total_seconds())
            from start_guard import bind as bind_start_guard
            bind_start_guard(recheck,manager.kernel,run,witnesses,inputs['boot'])
            manager.supervisor.begin_start(run['prepare'],inputs['boot'],recheck,run['dispatch'],adapter_deadline=time.monotonic()+remaining)
            return False
        created=manager.supervisor.poll_start(run['prepare'])
        if not created.get('handshakeReady'):return False
        self.latch('sdk-started',created);manager.observation(run,created,'RUNNING');s.checkpoint('sdk-started');return True

    def cleanup_receipt(self,dispatch):
        receipt=self.supervisor.observe(dispatch);process=self.supervisor.processes.get(dispatch)
        if receipt['state'] not in ('EXITED','FAILED') or not receipt.get('cleanupComplete') or not receipt.get('jobZeroActive') or receipt.get('activeProcesses')!=0:return None
        if process is not None and process.poll() is None:return None
        return receipt


class ServicesPurchase(PurchaseService):
    def __init__(self,manager,profile):
        required={'credentialExpiry','approvalIssuer','qualificationIssuer','acceptanceIssuer','runId','image','sdkWorkflow','producer'}
        if set(profile)!=required:raise ValueError('SERVICES_NORMAL_PURCHASE_PROFILE_ONLY')
        existing=(manager.root/'controller/purchase/service.db').is_file()
        super().__init__(manager,profile)
        self.workflow=CooperativePurchaseWorkflow(self,event_reader_factory=PollingPurchaseEvents)
        self.delivery=AuthorityInbox(self.root/'delivery',profile['acceptanceIssuer'])
        self.phase=self.journal.get('normal-phase') or 'SETUP';self.trace=[];self.recovery_held=existing
        self.current_channels_error=None
        broker=getattr(manager,'services_purchase_broker',None)
        if broker is not None:broker.attach(manager,self)
        if existing and self.phase in ('SOURCE','OBSERVE','BILL_REQUEST','BILL','SDK_EFFECT','DELIVERY'):
            from services_purchase_recovery import qualified_channels
            try:
                channels=qualified_channels(manager)
                if channels is not None:manager.purchase_channels=channels;self.attach_channels(manager)
            except RuntimeError as error:self.current_channels_error=str(error)
        if existing and self.phase=='DONE':
            receipt=self.commands.replay('command:logical:purchase-acceptor:purchase-service-accept')
            with closing(sqlite3.connect(Path(manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                row=db.execute("SELECT body FROM purchase_s2_work WHERE work='p'").fetchone()
            state={} if row is None else json.loads(row[0]);delivery=state.get('delivery') or {}
            if (receipt.get('status')!='COMMITTED' or delivery.get('decision')!='Accept'
                    or delivery.get('id')!=receipt['result']['acceptanceRef']['objectId'] or state.get('report')!=self.message['reportDigest']):
                raise RuntimeError('P_COMPLETED_ORIGINAL_MISMATCH')
            self.status=dict(state='P_COMPLETED',accepted=receipt['result'],originalReadback=True)

    def checkpoint(self,stage,actors=None):
        # Actual normal owner evidence only. It grants no parent-death recovery.
        self.journal.put('normal-checkpoint-'+stage,dict(ownerPid=os.getpid(),actors=actors or {},atNs=str(time.monotonic_ns())))

    def frame(self,channel):
        if isinstance(channel,OriginalPurchasePipe):
            try:return channel.read_original(self.phase)
            except PendingPurchaseFrame:raise Pending()
        try:line=channel.queue.get_nowait()
        except Empty:raise Pending()
        if not line or len(line)>1024*1024 or not line.endswith(b'\n'):raise RuntimeError('PURCHASE_CHANNEL_CLOSED')
        return json.loads(line)

    def move(self,phase):
        self.trace.append(dict(before=self.phase,after=phase,at=time.monotonic()));self.phase=phase
        self.journal.put('normal-phase',phase)

    def tick(self):
        try:
            if self.recovery_held:
                if self.phase=='DONE':return self.status
                if not self.resume_original():
                    self.status=dict(state='P_WAIT_ORIGINAL_RECOVERY',phase=self.phase,newSendAllowed=False,
                        originalDeadline=self.deadline,retainOriginalReserve=True,reason=getattr(self,'current_channels_error',None) or self.journal.get('normal-first-send-error') or self.journal.get('normal-query-worker-error'))
                    return self.status
            self.step()
        except Pending:pass
        except OSError as error:
            self.status=dict(state='P_WAIT_ORIGINAL_IO',phase=self.phase,error=str(error),newSendAllowed=False)
        except (RuntimeError,ValueError) as error:
            import traceback
            self.status=dict(state='P_WAIT_ORIGINAL',phase=self.phase,error=str(error),trace=traceback.format_exc())
            raise RuntimeError('P_ORIGINAL_PHASE:'+str(error)) from error
        self.status=dict(self.status,phase=self.phase)
        return self.status

    def resume_original(self):
        """Resume terminal SDK delivery from independently checked originals."""
        if self.manager.kernel.rpc('logical:'+P,'domain')['mode']!='SERVING':return False
        if getattr(self,'current_channels_error',None):return False
        if (self.phase in ('ADMIT','RECHECK') or (self.phase in ('PREPARE','ACTIVATE','RESERVE','CERTIFY','QUALIFY_CONSUME','CANDIDATE') and self.journal.get('normal-prepared-exit') is not None)) and getattr(self.manager,'services_purchase_broker',None) is not None:
            broker=self.manager.services_purchase_broker
            if self.journal.get('normal-prepared-exit') is not None:
                from services_purchase_prepared import verify_original
                verify_original(self)
                if self.journal.get('normal-unreserved-origin') is not None and self.journal.get('normal-unreserved-reservation') is None:
                    from services_purchase_unreserved import reserve_original
                    reserve_original(self)
                if self.journal.get('certified') is None:
                    proof='s2-conditional-quote-fixture-v1'
                    certified=self.authority(self.certification,'source',CERT,'SOURCE_CERTIFICATION',dict(operation='QualifySource',proof=proof),{'approvals':{proof:h({'quote':'Q-01'})}})
                    if certified is None:return False
                    self.journal.put('certified',certified)
            if self.journal.get('mapping') is None:
                from services_purchase_broker import admit_unissued
                admit_unissued(self,broker);return False
            if broker.pending_description is None:return False
            from services_purchase_broker import launch_recovery
            launch_recovery(self,broker)
            if self.journal.get('normal-first-send-completed') is None:return False
            self.recovery_held=False;self.move('DELIVERY');return True
        if self.phase in ('SETUP','APPROVAL','BIND','QUALIFY_PREPARE','PREPARE','ACTIVATE','RESERVE','CERTIFY','QUALIFY_CONSUME','CANDIDATE'):
            from services_purchase_recovery import resume_unstarted
            return resume_unstarted(self)
        if self.phase in ('SOURCE','OBSERVE','BILL_REQUEST','BILL','SDK_EFFECT'):
            from services_purchase_recovery import resume_consumed
            return resume_consumed(self)
        if self.phase!='DELIVERY':return False
        if self.journal.get('normal-recovery-disposition') is not None:
            from services_purchase_recovery import resume_consumed
            return resume_consumed(self)
        j=self.journal;exit=j.get('sdk-exited');bill=j.get('settled');effect=j.get('effect')
        if exit is None or bill is None or effect is None:return False
        head=self.manager.kernel.rpc('logical:'+P,'run',dict(binding='p-run:0'))
        if head['slotState']!='RELEASED' or head['result']!='FINISHED':raise RuntimeError('P_RECOVERY_ORIGINAL_SDK_EXIT_REQUIRED')
        with closing(sqlite3.connect((self.root/'source.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute("SELECT body FROM s2_bills WHERE dimension='PURCHASE' AND original=?",(effect['requestId'],)).fetchone()
            history=db.execute("SELECT body FROM s2_bill_history WHERE dimension='PURCHASE' AND original=? AND revision=?",(effect['requestId'],bill['revision'])).fetchone()
        if row is None or history is None or json.loads(row[0])!=bill or json.loads(history[0])!=bill:
            raise RuntimeError('P_RECOVERY_ORIGINAL_BILL_REQUIRED')
        if not self.recover_effect() or self.workflow.confirmed_effect() is None:return False
        self.recovery_held=False
        return True

    def close(self):
        worker=getattr(self,'first_send_worker',None)
        if worker is not None:
            worker.join(timeout=2)
            if worker.is_alive():raise RuntimeError('FIRST_SEND_RECOVERY_OWNER_ACTIVE')
        query=getattr(self,'normal_query_worker',None)
        if query is not None:
            query.join(timeout=2)
            if query.is_alive():raise RuntimeError('P_ORIGINAL_QUERY_OWNER_ACTIVE')
        channels={name:getattr(self,name,None) for name in ('d','source')}
        super().close()
        broker=getattr(self.manager,'services_purchase_broker',None)
        if broker is not None:broker.suspend()
        for name,channel in channels.items():
            if channel is not None and self.owned_channels:
                code=channel.child.poll()
                if code is None:raise RuntimeError('P_ORIGINAL_CHANNEL_EXIT_UNPROVEN')
                self.journal.put('normal-'+name+'-exit',dict(pid=channel.child.pid,exitCode=code,waitCompleted=True))

    def step(self):
        j=self.journal;phase=self.phase
        if phase!='DONE' and self.manager.kernel.rpc('logical:'+P,'domain')['mode']!='SERVING':
            self.status=dict(state='P_WAIT_ORIGINAL_DOMAIN',phase=phase,newSendAllowed=False);return
        if phase=='SETUP':self.setup();self.move('APPROVAL')
        elif phase=='APPROVAL':
            approved=self.authority(self.approval,'approval',PA,'BUYER_APPROVAL',dict(operation='Approve',approval='p-approval',specDigest=h(self.spec())))
            if approved is not None:j.put('approved',approved);self.move('BIND')
        elif phase=='BIND':self.bind();self.move('QUALIFY_PREPARE')
        elif phase=='QUALIFY_PREPARE':
            if self.qualify('prepare') is not None:self.move('PREPARE')
        elif phase=='PREPARE':
            if self.workflow.prepare():self.move('ACTIVATE')
        elif phase=='ACTIVATE':
            if self.activate():self.move('RESERVE')
        elif phase=='RESERVE':self.reserve();self.move('CERTIFY')
        elif phase=='CERTIFY':
            proof='s2-conditional-quote-fixture-v1'
            certified=self.authority(self.certification,'source',CERT,'SOURCE_CERTIFICATION',dict(operation='QualifySource',proof=proof),{'approvals':{proof:h({'quote':'Q-01'})}})
            if certified is not None:j.put('certified',certified);self.move('QUALIFY_CONSUME')
        elif phase=='QUALIFY_CONSUME':
            if self.qualify('consume') is not None:self.move('CANDIDATE')
        elif phase=='CANDIDATE':
            if self.workflow.await_candidate():self.move('ADMIT')
        elif phase=='ADMIT':self.admit();self.move('CHANNELS')
        elif phase=='CHANNELS':
            if j.get('normal-channel-intent') is None:j.put('normal-channel-intent',dict(attempt='p-execute',fence=j.get('mapping')['sourceFence']))
            # Fresh genesis only. Existing original databases require recovery.
            image=Path(self.profile['image']);fence=j.get('mapping')['sourceFence']
            broker=getattr(self.manager,'services_purchase_broker',None)
            if broker is not None and (self.d is None or self.d is broker.admission_guard):
                channels=broker.open_original(self);self.d=channels['d'];self.source=channels['source'];self.owned_channels=False
            if self.d is None:
                if (self.root/'d.db').exists():raise RuntimeError('P_ORIGINAL_DATABASES_EXIST')
                self.d=OriginalPurchasePipe([ROOT/'target/debug/egress-process-fixture.exe',self.root/'d.db',fence,'OWNED_OLD_PROCESS_EXITED_OR_FRESH'],self.root/'d.stderr',max_frames=16)
            if self.source is None:
                if (self.root/'source.db').exists():raise RuntimeError('P_ORIGINAL_DATABASES_EXIST')
                self.source=OriginalPurchasePipe([image/'python/python.exe','-I','-B',ROOT/'tools/v40_s2_source.py',self.root/'source.db','purchase',ROOT/'contracts/v40-reference/scenarios.json'],self.root/'source.stderr',max_frames=16)
            self.source.send_original('genesis-counts',dict(method='counts'));self.move('CHANNEL_READY')
        elif phase=='CHANNEL_READY':
            if j.get('normal-d-ready') is None:j.put('normal-d-ready',self.frame(self.d));return
            counts=self.frame(self.source)
            if counts!=dict(requests=0,orders=0,queries=0):raise RuntimeError('P_SOURCE_GENESIS_REQUIRED')
            self.move('SEND')
        elif phase=='SEND':
            mapping=j.get('mapping');intent=dict(attempt='p-execute',mapping=mapping)
            if j.get('send-intent') is None:j.put('send-intent',intent)
            elif j.get('send-intent')!=intent:raise RuntimeError('P_ORIGINAL_SEND_INTENT_CHANGED')
            grant=self.manager.kernel.rpc('logical:'+D,'send-grant',dict(attempt='p-execute'))
            self.d.send_original('execute-to-d',dict(grant=grant,mapping=mapping));self.move('RECHECK')
        elif phase=='RECHECK':
            check=self.frame(self.d)
            if check.get('event')!='recheck':raise RuntimeError('PURCHASE_D_RECHECK')
            self.d.send_original('execute-recheck',dict(ok=self.manager.kernel.rpc('logical:'+D,'recheck-send',dict(grant=check['grant']))));self.move('TRANSPORT')
        elif phase=='TRANSPORT':
            transport=self.frame(self.d);mapping=j.get('mapping')
            if transport.get('event')!='transport' or transport['mapping']!=mapping:raise RuntimeError('PURCHASE_D_TRANSPORT')
            p=mapping['parameters'];request_id='p-'+mapping['businessKey']
            packet=dict(method='execute',senderFence=mapping['sourceFence'],purchase=dict(requestId=request_id,requisition=p['requisitionId'],approvalLot=p['approvedBatchId'],operation='CREATE_ORDER',quoteRef='Q-01',quoteRevision='1',supplier='SUP-01',sku='SKU-01',quantity='7',unitPrice='3',currency='TEST'))
            original=j.get('normal-source-intent')
            if original is None:j.put('normal-source-intent',packet)
            elif original!=packet:raise RuntimeError('P_SOURCE_ORIGINAL_PACKET_CHANGED')
            self.source.send_original('execute-to-source',packet);self.move('SOURCE')
        elif phase=='SOURCE':
            actual=self.frame(self.source);mapping=j.get('mapping')
            if actual.get('state')!='COMMITTED' or actual.get('amount')!=mapping['parameters']['totalMinor']:raise RuntimeError('PURCHASE_ORIGINAL_NOT_CONFIRMED')
            j.put('normal-source-original',actual)
            self.d.send_original('original-effect-to-d',dict(ok=dict(actual,knowledge='CONFIRMED',businessKey=mapping['businessKey'],parametersDigest=h(mapping['parameters']))));self.move('OBSERVE')
        elif phase=='OBSERVE':
            observed=self.frame(self.d)['result']
            self.command(P,'observe','ObserveEffect',dict(actionRef=ref('p-action'),attemptRef=ref('p-execute'),sourceObservationRef=ref(observed['observationId'])),witnesses={'source':{observed['observationId']:observed}})
            j.put('effect',dict(observation=observed,requestId=j.get('normal-source-intent')['purchase']['requestId']));self.move('BILL_REQUEST')
        elif phase=='BILL_REQUEST':
            self.source.send_original('purchase-original-bill',dict(method='bill',dimension='PURCHASE',original=j.get('effect')['requestId']));self.move('BILL')
        elif phase=='BILL':
            bill=self.frame(self.source);record=bill['recordId']
            if bill.get('final') is not True or bill.get('dimension')!='PURCHASE' or bill.get('original')!=j.get('effect')['requestId']:
                raise RuntimeError('P_ORIGINAL_FINAL_BILL_REQUIRED')
            usage=dict(meterAuthority=ref('s2-source-meter'),accountRef=ref('synthetic-account'),resourceDimension='PURCHASE',unit='TEST_CNY_FEN',billableInvocationRef=ref('p-action:PURCHASE:TEST_CNY_FEN'),streamId=j.get('effect')['requestId'],recordId=record,revision=bill['revision'],mode='CUMULATIVE',amount=bill['amount'],finalFlag=bill['final'],evidenceRef=ref(record))
            self.command(P,'bill-'+h(usage),'RecordUsage',usage,witnesses={'meters':{record:usage}});j.put('settled',bill);self.move('SDK_EFFECT')
        elif phase=='SDK_EFFECT':
            if j.get('normal-recovery-disposition') is not None:
                from services_purchase_recovery import failed_original_ready
                if failed_original_ready(self):self.move('DELIVERY')
            elif self.workflow.finish_effect():self.move('DELIVERY')
        elif phase=='DELIVERY':
            if j.get('delivery-authorized') is None:
                request=dict(version='agentos-authority-inbox/1',purpose='PURCHASE_ACCEPTANCE',deadline=self.deadline,
                    producerReport=self.message['reportDigest'],runId=self.profile['runId'],installation=self.manager.image_lease_config,
                    effect=j.get('effect'),bill=j.get('settled'),sdkExit=j.get('normal-first-send-sdk-exit') or j.get('sdk-exited') or j.get('sdk-failed-exit'))
                if j.get('normal-first-send-completed') is not None:
                    request['firstSendRecovery']=j.get('normal-first-send-completed')
                    if j.get('normal-prepared-exit') is not None:request['originalPreparationExit']=j.get('normal-prepared-exit')
                    else:request['originalSdkExit']=j.get('sdk-failed-exit')
                    if j.get('normal-unreserved-origin') is not None:request['unreservedOriginal']=j.get('normal-unreserved-origin')
                    if j.get('normal-partial-prepare-completed') is not None:
                        from services_purchase_partial import witness
                        request['partialPrepareOriginal']=witness(self)
                if j.get('normal-recovery-disposition') is not None:request['sdkDisposition']=j.get('normal-recovery-disposition')
                response=self.delivery.poll('acceptance',request)
                if response is None:return
                if response['decision']!='APPROVE':raise RuntimeError('PURCHASE_ACCEPTANCE_REJECTED')
                j.put('delivery-authorized',dict(request=request,response=response))
            self.finish_delivery()
            if self.status['state']=='P_COMPLETED':self.move('DONE')


def advance_purchase(execution):
    manager=execution.managed;profile=manager.services_settings.get('purchase_profile')
    if not profile or not profile.get('producer'):return
    service=getattr(execution,'purchase',None)
    if service is None:
        job=next((job for job in execution.jobs.values() if job.name==profile['producer']),None)
        if job is None or job.phase!='DONE':return
        accepted=job.receipt('acceptor','decide-delivery')
        if accepted is None:return
        (manager.root/'controller').mkdir(exist_ok=True)
        AcceptedHandoff(manager.root/'controller/rp-handoff.db',manager.kernel.database).publish(job.name,'p',accepted['result'])
        service=ServicesPurchase(manager,dict(profile));execution.purchase=service
    elif service.profile!=profile:raise RuntimeError('SERVICES_PURCHASE_ORIGINAL_PROFILE_CHANGED')
    service.tick()
