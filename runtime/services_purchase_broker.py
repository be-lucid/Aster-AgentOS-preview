"""Application-owned R/P parent authority; SDKs receive no signing key."""
from contextlib import closing
from copy import deepcopy
from datetime import datetime,timezone
from pathlib import Path
from types import SimpleNamespace
from threading import Thread
import json,secrets,sqlite3
from kernel_client import canonical,ref,extension_wire
from purchase_broker import PurchasePipeOwner
from purchase_owner_journal import NativeIdentityProvider
from purchase_owner_authority import PurchaseOwnerAuthority
from purchase_service import h
from services_purchase_io import OriginalPurchasePipe


class TrackedPipe(OriginalPurchasePipe):
    def __init__(self,broker,role,pipe):self.broker=broker;self.role=role;self.pipe=pipe
    def __getattr__(self,name):return getattr(self.pipe,name)
    def send(self,frame):return self.broker.owner.transfer(self.role,'send',frame)
    def receive(self):return self.broker.owner.transfer(self.role,'receive')
    def call(self,frame):return self.broker.owner.transfer(self.role,'call',frame)
    def send_original(self,key,frame):
        raw=canonical(frame);old=self.original_writes.get(key)
        if old is not None:
            if old['packet']!=raw:raise RuntimeError('ORIGINAL_PIPE_PACKET_CHANGED:'+key)
            return old['state']
        saved=dict(packet=raw,state='UNKNOWN');self.original_writes[key]=saved
        self.broker.owner.transfer(self.role,'send',frame);saved['state']='SENT';return 'SENT'
    def close(self):pass  # The live application parent retains creation HANDLEs.


class AuthorizedPipe:
    def __init__(self,channel,role,pipe):self.channel=channel;self.role=role;self.child=pipe.child
    def send(self,frame):return self.channel.transfer(self.role,'send',frame)
    def receive(self):return self.channel.transfer(self.role,'receive')
    def call(self,frame):return self.channel.transfer(self.role,'call',frame)
    def close(self):pass


class ApplicationIdentity(NativeIdentityProvider):
    def __init__(self,broker):super().__init__();self.broker=broker
    def authority(self,root):
        if Path(root).resolve()!=self.broker.root:raise RuntimeError('FIRST_SEND_APPLICATION_SCOPE')
        with closing(sqlite3.connect(Path(self.broker.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            installation=db.execute('SELECT installation_id FROM authority_installation WHERE installation_key=1').fetchone()[0]
        return dict(installationId=installation,tenant='t',domain='d')


class FirstSendView:
    def __init__(self,service,manager,profile):
        object.__setattr__(self,'original',service);object.__setattr__(self,'manager',manager);object.__setattr__(self,'profile',profile)
    def __getattr__(self,name):return getattr(self.original,name)
    def __setattr__(self,name,value):setattr(self.original,name,value)


class ServicesPurchaseBroker:
    def __init__(self,root,candidate,declaration,key):
        self.root=Path(root).resolve()/'managed/controller/purchase';self.candidate=candidate
        self.declaration=deepcopy(declaration);self.key=key;self.kernel=None;self.owner=None;self.authority=None;self.profile=None
        self.pending_description=None;self.pending_stage=None
        self.admission_guard=None
    def attach(self,manager,service):
        if Path(service.root).resolve()!=self.root or manager.kernel is not self.kernel:raise RuntimeError('FIRST_SEND_APPLICATION_SCOPE')
        if self.profile is None:self.profile=canonical(service.profile)
        elif self.profile!=canonical(service.profile):raise RuntimeError('FIRST_SEND_ORIGINAL_PROFILE_CHANGED')
        manager.first_send_parent=self.request
        # The accepted cold-C protocol requires a real prior D exit even before
        # EXEC admission. This application-owned empty channel carries no grant.
        if self.admission_guard is None and service.journal.get('mapping') is None:
            fence=json.loads(Path(self.kernel.config).read_bytes()).get('sender_fence',1)
            self.admission_guard=OriginalPurchasePipe(self.args(fence)[0],self.root/'pre-admission-d.stderr',max_frames=16)
            ready=self.admission_guard.receive()
            service.journal.put('normal-pre-admission-d-ready',ready)
            service.journal.put('normal-d-ready',ready)
        if self.admission_guard is not None and self.admission_guard.child.poll() is None:
            service.d=self.admission_guard;service.owned_channels=True
    def args(self,fence):
        install=Path(self.candidate['root']);image=install/self.candidate['images']['openjiuwen/python']
        return ([install/'target/debug/egress-process-fixture.exe',self.root/'d.db',fence,'OWNED_OLD_PROCESS_EXITED_OR_FRESH'],
            [image/'python/python.exe','-I','-B',install/'tools/v40_s2_source.py',self.root/'source.db','purchase',install/'contracts/v40-reference/scenarios.json'])
    def open_original(self,service):
        self.attach(service.manager,service)
        if self.admission_guard is not None and self.admission_guard.child.poll() is None:
            self.admission_guard.close();self.admission_guard.child.wait(timeout=5)
            service.journal.put('normal-pre-admission-d-exit',dict(pid=self.admission_guard.child.pid,waitCompleted=True))
        with closing(sqlite3.connect(Path(self.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute("SELECT action_id,mapped_digest,send_grant FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute'").fetchone()
        if row is None:raise RuntimeError('FIRST_SEND_ORIGINAL_ADMISSION_REQUIRED')
        if self.owner is None:self.owner=PurchasePipeOwner(self.root,secrets.token_hex(32),pipe_factory=lambda args,log:OriginalPurchasePipe(args,log,max_frames=16),identity_provider=ApplicationIdentity(self))
        origin=dict(action=row[0],attempt='p-execute',mappingDigest=row[1],grantDigest=h(json.loads(row[2])),installation=self.candidate['configDigest'])
        domain=self.kernel.rpc('operator','domain');fence=json.loads(Path(self.kernel.config).read_bytes()).get('sender_fence',1)
        def register(owner):
            self.authority=PurchaseOwnerAuthority(owner,self.key,self.key.public_key().public_bytes_raw().hex())
            self.authority.checkpoint(h(dict(profile=service.profile,deadline=service.deadline,mapping=service.journal.get('mapping'),report=service.message['reportDigest'])))
        desc=self.owner.open_pair(domain['writerGeneration'],fence,*self.args(fence),lambda:True,origin,on_origin=register)
        service.journal.put('normal-d-ready',desc['dReady'])
        return self.channels(desc)
    def channels(self,desc):
        return dict(d=TrackedPipe(self,'D',self.owner.pipes['PURCHASE_D']),source=TrackedPipe(self,'SOURCE',self.owner.pipes['PURCHASE_SOURCE']),fence=desc['fence'],dReady=desc['dReady'])
    def suspend(self):
        if self.owner is None or not self.owner.pipes:return
        self.owner.close_and_wait()
        if self.owner.unforwarded('p-execute') and self.authority is not None:self.authority.freeze()
    def pending_pair(self,kernel,fence):
        if kernel is not self.kernel or self.owner is None or self.authority is None:raise RuntimeError('FIRST_SEND_PARENT_AUTHORITY_REQUIRED')
        desc=self.owner.open_pending_pair(kernel.rpc('operator','domain')['writerGeneration'],fence,*self.args(fence),lambda:True,self.owner.current_origin)
        self.pending_description=desc;return self.channels(desc)
    def request(self,operation,**payload):
        if self.authority is None:raise RuntimeError('FIRST_SEND_PARENT_AUTHORITY_REQUIRED')
        if operation=='first-send-evidence':return dict(registration=self.authority.registration,frozen=self.authority.freeze())
        if operation=='first-send-sign':
            now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            return self.authority.sign(payload['scope'],now,payload['scope']['businessNotAfter'])
        raise RuntimeError('FIRST_SEND_PARENT_OPERATION_SCOPE')
    def close(self):
        if self.owner is not None and self.owner.pipes:self.owner.close_and_wait()
        if self.admission_guard is not None and self.admission_guard.child.poll() is None:self.admission_guard.close()


def recovery_profile(service,broker):
    profile=deepcopy(service.profile);profile['firstSendContinuation']=deepcopy(broker.declaration)
    return profile


def admit_unissued(service,broker):
    role='logical:purchase-owner';name='services-first-send-admit-unissued';key='command:'+role+':'+name
    if service.commands.known(key):receipt=service.commands.replay(key)
    else:
        basis=service.manager.kernel.rpc(role,'first-send-basis',dict(operation='AdmitUnissued',attempt='p-execute',action='p-action'))
        payload=dict(operation='AdmitUnissued',attemptRef=ref('p-execute'),actionRef=ref('p-action'),basisDigest=basis['basisDigest'])
        command=extension_wire(name,'FirstSend','v40-first-send-1',ref('p'),payload,basis['expectedVersions'],service.deadline)
        receipt=service.commands.rpc(role,'submit',dict(command=command))
    if receipt['status']!='COMMITTED':raise RuntimeError('FIRST_SEND_UNISSUED_ORIGINAL_REJECTED:'+str(receipt))
    result=receipt['result']
    if result['nonConsuming'] is not True or result['ordinarySendAllowed'] is not False:raise RuntimeError('FIRST_SEND_UNISSUED_NONCONSUMING_REQUIRED')
    service.journal.put('mapping',result['mapping']);service.journal.put('normal-unissued-admission',result)
    channels=broker.open_original(service);service.d=channels['d'];service.source=channels['source'];service.owned_channels=False
    broker.pending_stage='HIGHER_FENCE_CURRENT_C_REQUIRED'


def launch_recovery(service,broker):
    """Reuse the existing R/P target/authorization/consumption on an owned worker."""
    if getattr(service,'first_send_worker',None) is not None:return
    def run():
        artifacts=None;target=None
        try:
            from artifacts import Artifacts
            from purchase_first_send_recovery import PurchaseFirstSendRecovery
            from purchase_first_send_target import PurchaseFirstSendTarget
            from purchase_first_send import consume_first_send
            from v40_2_first_send_target_profile import register_target
            from controller_qualification import update_config
            original=service.manager;manager=SimpleNamespace(**vars(original))
            artifacts=Artifacts(original.artifacts.root,'t','d');manager.artifacts=artifacts;manager.first_send_parent=broker.request
            profile=recovery_profile(service,broker);view=FirstSendView(service,manager,profile)
            request=dict(version='agentos-authority-inbox/1',purpose='FIRST_SEND_CATALOG',deadline=service.deadline,installation=manager.image_lease_config,
                runId=profile['runId'],producerReport=service.message['reportDigest'],profile=broker.declaration['profile'],qualification=broker.declaration['qualificationRecord'])
            import time
            while True:
                response=service.certification.poll('first-send-catalog',request)
                if response is not None:
                    if response['decision']!='APPROVE':raise RuntimeError('FIRST_SEND_CATALOG_REJECTED')
                    break
                if datetime.now(timezone.utc)>=datetime.fromisoformat(service.deadline.replace('Z','+00:00')):raise RuntimeError('FIRST_SEND_ORIGINAL_DEADLINE')
                time.sleep(.025)
            register_target(manager.kernel,profile,service.commands)
            recovery=PurchaseFirstSendRecovery(view);recovery.prepare();target=PurchaseFirstSendTarget(view);service.first_target=target
            while not target.ready():
                if datetime.now(timezone.utc)>=datetime.fromisoformat(service.deadline.replace('Z','+00:00')):raise RuntimeError('FIRST_SEND_ORIGINAL_DEADLINE')
                time.sleep(.025)
            authorization=recovery.authorize(target.config['targetRunId']+':0')
            from purchase_authorized_channel import AuthorizedPurchaseChannel,FrozenHostVerifier
            timings=[]
            def observed(value):timings.append(value);service.journal.put('normal-first-send-readonly-timings',timings)
            channel=AuthorizedPurchaseChannel(broker.owner,authorization,service.journal.get('mapping'),FrozenHostVerifier(broker.candidate,manager.kernel.database,manager.kernel.config,observe=observed))
            channels=dict(d=AuthorizedPipe(channel,'D',broker.owner.pipes['PURCHASE_D']),source=AuthorizedPipe(channel,'SOURCE',broker.owner.pipes['PURCHASE_SOURCE']),fence=authorization['grant']['sender_fence'],authorizationRef=authorization['authorizationRef'])
            if not consume_first_send(view,authorization,channels):raise RuntimeError('FIRST_SEND_ORIGINAL_RESULT_UNKNOWN')
            service.d=channels['d'];service.source=channels['source'];service.owned_channels=False
            if not view.settle():raise RuntimeError('FIRST_SEND_ORIGINAL_BILL_UNKNOWN')
            while not target.workflow.finish_effect():
                if datetime.now(timezone.utc)>=datetime.fromisoformat(service.deadline.replace('Z','+00:00')):raise RuntimeError('FIRST_SEND_ORIGINAL_DEADLINE')
                time.sleep(.025)
            service.journal.put('normal-first-send-sdk-exit',target.journal.get('sdk-exited'))
            service.journal.put('normal-first-send-sdk-loaded',target.journal.get('sdk-loaded'))
            service.journal.put('normal-first-send-binding',target.config['targetRunId']+':0')
            service.journal.put('normal-first-send-completed',dict(authorization=authorization,originalDeadline=service.deadline,newExecuteAttempt=False))
        except Exception as error:
            import traceback
            service.journal.put('normal-first-send-error',dict(type=type(error).__name__,detail=str(error),trace=traceback.format_exc()))
        finally:
            if target is not None:target.close()
            if artifacts is not None:artifacts.close()
    service.first_send_worker=Thread(target=run,name='services-original-first-send',daemon=True);service.first_send_worker.start()
