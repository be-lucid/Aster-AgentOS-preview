"""Current component proof inbox. The controller holds no qualification signing key."""
from contextlib import closing
from datetime import datetime,timedelta,timezone
from pathlib import Path
import hashlib,json,os,secrets,sqlite3,subprocess
from concurrent.futures import ThreadPoolExecutor
from time import perf_counter
import time
from kernel_client import canonical,ref,wire

def next_fence(current,consumed):return max([int(current),1,*map(int,consumed)])+1

def component_horizon(manager,saved):
    """Use original P/control windows; never extend a business/EXECUTE deadline.

    B still authorizes each operation independently. After every fixed recovery
    window expires, late bills need original disposition, not newly made Serving.
    """
    if saved.get('application',{}).get('qualification',{}).get('profile')!='RP_STANDING':return manager.deadline
    with closing(sqlite3.connect(Path(manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN') # Work owner, bindings and T2 facts share one read snapshot.
        row=db.execute("SELECT c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id='p'").fetchone()
        if row is None:raise RuntimeError('PURCHASE_ORIGINAL_DEADLINE_REQUIRED')
        deadline=json.loads(row[0]).get('deadline')
        if not isinstance(deadline,str) or not deadline:raise RuntimeError('PURCHASE_ORIGINAL_DEADLINE_REQUIRED')
        def instant(value):
            try:
                if not isinstance(value,str) or len(value)!=24 or not value.isascii():raise ValueError()
                at=datetime.strptime(value,'%Y-%m-%dT%H:%M:%S.%fZ')
                if at.year<1970 or at.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'!=value:raise ValueError()
                return at
            except (ValueError,TypeError):raise RuntimeError('PURCHASE_ORIGINAL_RECOVERY_HORIZON_INVALID') from None
        instant(deadline)
        def columns(table):return {r[1] for r in db.execute('PRAGMA table_info('+table+')')}
        # Minimal historical fixtures cannot prove a current owner or recovery
        # scope; retain P's original deadline rather than infer a new window.
        if 'owner' not in columns('work_items'):return deadline
        owner=db.execute("SELECT owner FROM work_items WHERE tenant_id='t' AND domain_id='d' AND work_id='p'").fetchone()[0]
        if not isinstance(owner,str) or not owner:return deadline
        if not {'tenant_id','domain_id','action_id','work_id'}<=columns('actions'):return deadline
        recovery_columns={'tenant_id','domain_id','recovery_id','action_id','obligation_id','owner','query_task_id','expires_at','fenced'}
        if (recovery_columns<=columns('recovery_bindings')
                and {'tenant_id','domain_id','obligation_id','work_id','owner'}<=columns('obligations')
                and {'tenant_id','domain_id','task_id','recovery_id'}<=columns('recovery_query_tasks')):
            bindings=db.execute("""SELECT r.expires_at,r.fenced FROM recovery_bindings r
                JOIN actions a USING(tenant_id,domain_id,action_id)
                JOIN obligations o ON o.tenant_id=r.tenant_id AND o.domain_id=r.domain_id AND o.obligation_id=r.obligation_id
                JOIN recovery_query_tasks q ON q.tenant_id=r.tenant_id AND q.domain_id=r.domain_id AND q.recovery_id=r.recovery_id AND q.task_id=r.query_task_id
                WHERE r.tenant_id='t' AND r.domain_id='d' AND a.work_id='p' AND o.work_id='p' AND r.owner=? AND o.owner=?""",(owner,owner)).fetchall()
            if bindings:
                windows=[until for until,fenced in bindings if fenced==0]
                for until in windows:instant(until)
                return max([deadline,*windows])
        else:return deadline
        if not {'tenant_id','domain_id','commit_seq','principal','body'}<=columns('facts'):return deadline
        # Before BindRecovery, use the first original committed EXEC T2 per P
        # action. Match native purchase_s2::query_terms: floor(at) + 180 seconds.
        admissions=db.execute("""SELECT a.action_id,json_extract(CAST(f.body AS TEXT),'$.admittedAt') FROM facts f
            JOIN actions a ON a.tenant_id=f.tenant_id AND a.domain_id=f.domain_id AND a.action_id=json_extract(CAST(f.body AS TEXT),'$.command.payload.actionRef.objectId')
            WHERE f.tenant_id='t' AND f.domain_id='d' AND a.work_id='p' AND f.principal=?
            AND json_extract(CAST(f.body AS TEXT),'$.command.payloadType')='AdmitAttempt'
            AND json_extract(CAST(f.body AS TEXT),'$.command.payload.purpose')='EXECUTE'
            AND json_extract(CAST(f.body AS TEXT),'$.result.status')='COMMITTED' ORDER BY f.commit_seq""",(owner,)).fetchall()
        first={}
        for action,at in admissions:first.setdefault(action,at)
        try:windows=[(instant(at).replace(microsecond=0)+timedelta(seconds=180)).strftime('%Y-%m-%dT%H:%M:%S.000Z') for at in first.values()]
        except OverflowError:raise RuntimeError('PURCHASE_ORIGINAL_RECOVERY_HORIZON_INVALID') from None
        return max([deadline,*windows])

def verify_response(envelope,expected,issuer):
    if envelope['statement']!=expected:raise RuntimeError('QUALIFICATION_STATEMENT_CHANGED')
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(issuer)).verify(bytes.fromhex(envelope['signature']),
        b'agentos-recovery/1\0'+hashlib.sha256(canonical(expected)).digest())
    return envelope

def write(path,value):
    with path.open('xb') as out:out.write(canonical(value));out.flush();os.fsync(out.fileno())

def update_config(kernel,value):
    lifecycle=getattr(kernel,'controller_lifecycle',None)
    if lifecycle is not None:return lifecycle.change_scope(value)
    temporary=kernel.config.with_name('controller-config-'+secrets.token_hex(8)+'.tmp')
    write(temporary,value)
    # Windows readers may briefly hold the original without delete sharing.
    # Retry only the same durable bytes; failures retain the temporary evidence.
    end=time.monotonic()+1
    while True:
        try:os.replace(temporary,kernel.config);break
        except PermissionError:
            if time.monotonic()>=end:raise
            time.sleep(.005)

class CurrentComponents:
    """Owned development D/Source actors; proofs still come from a separate issuer."""
    def __init__(self,manager,candidate,profile=None):
        self.manager=manager;self.children=[];self.actors={};self.supervisors=[];self.purchase_pipes=[];install=Path(candidate['root'])
        preparation=candidate.get('componentPreparation')
        if preparation not in (None,'purchase-channel-overlap/1','purchase-channel-overlap/2'):raise RuntimeError('COMPONENT_PREPARATION_DECLARATION')
        channel_pool=channel_future=supervisor_pool=None;pending_supervisors=[];restore_verifier=None
        def receive_channels():
            # Only the controller thread mutates its actor graph. Even when a
            # different component fails, retain a successful parent's original
            # creation result before cleanup; never cancel a pending birth.
            manager.purchase_channels=channel_future.result()
            self.actors.update(manager.purchase_channels['actors'])
        def prepare_supervisor(root,image,role,error,*,lease=None,strict=False,database=None):
            from supervisor import Supervisor
            def work():
                if lease is None:lease_for_owner=manager.image_leases[str(Path(image).resolve())]
                else:lease_for_owner=lease
                options={'image_lease':lease_for_owner,'defer_execution_image':(Path(root)/'supervisor.db').is_file()}
                owned=Supervisor(root,image,recovery_rpc=manager.kernel.rpc,**options)
                try:
                    for dispatch, in owned.db.execute('SELECT dispatch_id FROM dispatches').fetchall():
                        receipt=owned.wait_cleanup(dispatch)
                        if not receipt['jobZeroActive'] or not receipt['cleanupComplete'] or strict and receipt.get('activeProcesses')!=0:raise RuntimeError(error)
                    return owned
                except BaseException:owned.close();raise
            def register(owned):
                self.supervisors.append(owned)
                self.registrations[role]=dict(kind='SUPERVISOR',database=str(database or owned.root/'supervisor.db'))
            if supervisor_pool is None:register(work())
            else:pending_supervisors.append((supervisor_pool.submit(work),register))
        def receive_supervisors():
            failures=[]
            for future,register in pending_supervisors:
                try:register(future.result())
                except BaseException as error:failures.append(error)
            pending_supervisors.clear()
            if failures:raise failures[0]
        config=json.loads(manager.kernel.config.read_bytes())
        with closing(sqlite3.connect(manager.kernel.database)) as db:
            consumed=[json.loads(r[0])['newSenderFence'] for r in db.execute('SELECT statement FROM requalification_proofs WHERE consumed=1')]
        self.fence=next_fence(config.get('sender_fence',1),consumed)
        self.registrations={role:dict(kind=role,database=str(manager.root/name)) for role,name in [('D','cold-d.db'),('SOURCE','cold-source.db')]}
        try:
            d=self.spawn([install/'target/debug/egress-process-fixture.exe',manager.root/'cold-d.db',str(self.fence),'OWNED_OLD_PROCESS_EXITED_OR_FRESH'])
            ready=json.loads(d.stdout.readline());self.actors['D']=dict(pid=d.pid,instanceNonce=ready['instanceNonce'])
            source=self.spawn([install/'target/debug/synthetic-source.exe',manager.root/'cold-source.db'])
            source.stdin.write(canonical(dict(op='resume-admission',fence=str(self.fence)))+b'\n');source.stdin.flush()
            if json.loads(source.stdout.readline())!={'ok':{'resumed':True}}:raise RuntimeError('CONTROLLER_SOURCE_FENCE')
            self.actors['SOURCE']=dict(pid=source.pid,instanceNonce=secrets.token_hex(32))
            manager.controller_actors=self.actors;config['sender_fence']=self.fence;update_config(manager.kernel,config)
            if profile and profile.get('profile') in ('RP_ORIGINAL','RP_STANDING'):
                from controller_application import scoped
                purchase=manager.root/'controller/purchase'
                python=install/candidate['images']['openjiuwen/python']/'python/python.exe'
                d_args=[install/'target/debug/egress-process-fixture.exe',purchase/'d.db',str(self.fence),'OWNED_OLD_PROCESS_EXITED_OR_FRESH']
                s_args=[python,'-I','-B',install/'tools/v40_s2_source.py',purchase/'source.db',purchase.name,install/'contracts/v40-reference/scenarios.json']
                if profile['profile']=='RP_STANDING':
                    if preparation in ('purchase-channel-overlap/1','purchase-channel-overlap/2'):
                        # The new fence is already durable. Neither this thread
                        # nor the future waits while holding lifecycle/transport
                        # locks; the channel owns its existing RPC lock protocol.
                        channel_pool=ThreadPoolExecutor(max_workers=1)
                        channel_future=channel_pool.submit(manager.open_purchase_channels)
                    else:
                        manager.purchase_channels=manager.open_purchase_channels();self.actors.update(manager.purchase_channels['actors'])
                else:
                    pd=self.spawn(d_args);ready=json.loads(pd.stdout.readline());self.actors['PURCHASE_D']=dict(pid=pd.pid,instanceNonce=ready['instanceNonce'])
                    ps=self.spawn(s_args);ps.stdin.write(canonical(dict(method='advanceSenderFence',senderFence=str(self.fence)))+b'\n');ps.stdin.flush()
                    if json.loads(ps.stdout.readline())!={'senderFence':str(self.fence)}:raise RuntimeError('CONTROLLER_PURCHASE_SOURCE_FENCE')
                    self.actors['PURCHASE_SOURCE']=dict(pid=ps.pid,instanceNonce=secrets.token_hex(32))
                self.registrations.update(PURCHASE_D=dict(kind='D',database=str(purchase/'d.db')),PURCHASE_SOURCE=dict(kind='SOURCE',database=str(purchase/'source.db')))
                import capabilities
                from supervisor import Supervisor
                if preparation=='purchase-channel-overlap/2':
                    # This pre-READY batch owns all constructor calls. Restore
                    # the existing held-lease verifier only after every task
                    # joins; explicit native image_lease verification remains.
                    restore_verifier=capabilities.verify_image
                    capabilities.verify_image=lambda path:manager.image_leases[str(Path(path).resolve())].identity()['imageDigest']
                    supervisor_pool=ThreadPoolExecutor(max_workers=3)
                sup=profile['supervisor'];image=Path(sup['image']).resolve();manager.image_leases[str(image)]
                prepare_supervisor(scoped(manager.root,sup['root']),image,'SUPERVISOR','CONTROLLER_SUPERVISOR_EXIT_REQUIRED')
                if profile.get('purchaseSupervisor'):
                    psup=profile['purchaseSupervisor'];pimage=Path(psup['image']).resolve();manager.image_leases[str(pimage)]
                    prepare_supervisor(scoped(manager.root,psup['root']),pimage,'PURCHASE_SUPERVISOR','CONTROLLER_PURCHASE_SUPERVISOR_EXIT_REQUIRED')
                self.actors['SUPERVISOR']=dict(pid=os.getpid(),instanceNonce=getattr(getattr(manager.kernel,'controller_lifecycle',None),'controller_nonce',secrets.token_hex(32)))
                for index,psup in enumerate(profile.get('firstSendSupervisors',[])):
                    pimage=Path(psup['image']).resolve();lease=manager.image_leases[str(pimage)]
                    prepare_supervisor(scoped(manager.root,psup['root']),pimage,'FIRST_SEND_SUPERVISOR_'+str(index),'FIRST_SEND_SUPERVISOR_EXIT_REQUIRED',lease=lease,strict=True)
                for index,nsup in enumerate(profile.get('nativeSupervisors',[])):
                    native_root=scoped(manager.root,nsup['root'])
                    declarations=profile.get('nativeSupervisorDeclarations')
                    if declarations is None:
                        allowed=native_root==(manager.root/'controller/purchase/disposition-runtime/supervisor').resolve()
                    else:
                        from purchase_native_continuation_service import config_directory
                        installed=json.loads((manager.root/'purchase-installation.json').read_bytes())['nativeContinuation'];expected=[]
                        for entry in [installed,*installed.get('successors',[])]:
                            root=(manager.root/'controller/purchase'/config_directory(entry,'runtimeDirectory','disposition-runtime')).resolve()
                            expected.append(dict(root=str(root/'supervisor'),database=str(root/'supervisor/supervisor.db'),image=str(Path(entry['image']).resolve()),binding=entry['targetRunId']+':0'))
                        if declarations!=expected:raise RuntimeError('NATIVE_SUPERVISOR_DECLARATION_CHANGED')
                        allowed=any(native_root==scoped(manager.root,v['root']) and Path(nsup['database']).resolve()==Path(v['database']).resolve() and Path(nsup['image']).resolve()==Path(v['image']).resolve() and nsup.get('binding')==v['binding'] for v in declarations)
                    if Path(nsup['database']).resolve()!=native_root/'supervisor.db' or not allowed:raise RuntimeError('NATIVE_SUPERVISOR_SCOPE')
                    native_image=Path(nsup['image']).resolve();lease=manager.image_leases[str(native_image)]
                    prepare_supervisor(native_root,native_image,'NATIVE_SUPERVISOR_'+str(index),'NATIVE_SUPERVISOR_EXIT_REQUIRED',lease=lease,strict=True,database=nsup['database'])
            receive_supervisors()
            if channel_future is not None:receive_channels()
            config['sender_fence']=self.fence
            manager.controller_actors=self.actors
            update_config(manager.kernel,config)
        except BaseException:
            try:receive_supervisors()
            except BaseException:pass
            if channel_future is not None:
                try:receive_channels()
                except BaseException:pass
            self.close();raise
        finally:
            if supervisor_pool is not None:supervisor_pool.shutdown(wait=True)
            if restore_verifier is not None:capabilities.verify_image=restore_verifier
            if channel_pool is not None:channel_pool.shutdown(wait=True)
    def spawn(self,args):
        child=subprocess.Popen(list(map(str,args)),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
        self.children.append(child);return child
    def close(self):
        for pipe in reversed(self.purchase_pipes):pipe.close()
        self.purchase_pipes=[]
        for supervisor in self.supervisors:supervisor.close()
        self.supervisors=[]
        for child in reversed(self.children):
            child.stdin.close()
            try:child.wait(timeout=5)
            except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)
            child.stdout.close()
        self.children=[]

class QualificationInbox:
    def __init__(self,manager,candidate,saved,components,exit_receipt,issuer):
        self.manager,self.candidate,self.saved,self.components=manager,candidate,saved,components
        self.exit_receipt=exit_receipt;self.issuer=issuer;self.pending=None
        self.deadline=component_horizon(manager,saved)
        self.root=manager.root/'controller/qualification';self.root.mkdir(parents=True,exist_ok=True)
    def request(self):
        started=perf_counter();manager=self.manager;basis=manager.kernel.rpc('operator','recovery-basis');basis_done=perf_counter()
        receipt=json.loads(Path(self.exit_receipt).read_bytes())
        if str(receipt['writerGeneration'])!=str(self.saved['writerGeneration']):raise RuntimeError('CONTROLLER_EXIT_GENERATION')
        actors=self.saved.get('runtimeActors',dict(WRITER=dict(pid=self.saved['writerPid']),D=self.saved['coldActors']['D']))
        generation=basis['writerGeneration'];folder=self.root/('generation-'+generation+'-'+secrets.token_hex(6));folder.mkdir()
        exits={}
        roles=['WRITER','D']+[r for r in ('SOURCE','PURCHASE_D','PURCHASE_SOURCE','SUPERVISOR') if r in actors]
        for role in roles:
            actual=receipt['actors'][role];expected=actors[role]
            if (actual['pid']!=expected['pid'] or not actual['waitCompleted']
                    or expected.get('instanceNonce') is not None and actual.get('instanceNonce')!=expected['instanceNonce']):raise RuntimeError('CONTROLLER_ACTOR_EXIT_REQUIRED')
            body=dict(version='recovery-actor-exit-1',role={'PURCHASE_D':'D','PURCHASE_SOURCE':'SOURCE'}.get(role,role),installationId=basis['installationId'],
                writerGeneration=str(self.saved['writerGeneration']),pid=str(actual['pid']),
                instanceNonce=expected.get('instanceNonce') or secrets.token_hex(32),waitCompleted=True,profile='OWNED_PROCESS_TREE')
            if role=='SUPERVISOR':
                with closing(sqlite3.connect(manager.kernel.database)) as db:
                    body['bindingIds']=[r[0] for r in db.execute("SELECT binding_id FROM run_bindings WHERE admission<>'RETIRED' ORDER BY binding_id")]
            path=folder/(role+'-exit.json');write(path,body);exits[role]=dict(path=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        exe=Path(self.candidate['root'])/'target/debug/recovery-component-snapshot.exe'
        registrations=self.components.registrations
        with ThreadPoolExecutor(max_workers=min(4,len(registrations))) as pool:
            values=list(pool.map(lambda reg:json.loads(subprocess.check_output([exe,reg['kind'],reg['database']],timeout=10)),registrations.values()))
        snapshots=dict(zip(registrations,values))
        now=datetime.now(timezone.utc)
        statement=dict(version='requalification-1',purpose='SERVING',basis=basis,scope='DEV_REGISTERED',
            notBefore=(now-timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%S.000Z'),notAfter=self.deadline,
            newSenderFence=str(self.components.fence),components=snapshots,exits={r:v['sha256'] for r,v in exits.items()})
        request=dict(statement=statement,issuer=self.issuer,components=self.components.registrations,exits=exits)
        temporary=folder/'request.tmp';write(temporary,request);os.replace(temporary,folder/'request.json')
        write(folder/'request-timings.json',dict(basisMilliseconds=round((basis_done-started)*1000),
            componentsAndExitsMilliseconds=round((perf_counter()-basis_done)*1000)))
        self.pending=(folder,request);return folder/'request.json'
    def poll(self):
        if self.pending is None:self.request()
        folder,request=self.pending;response=folder/'response.json'
        if not response.is_file():return None
        started=perf_counter();envelope=verify_response(json.loads(response.read_bytes()),request['statement'],self.issuer)
        key=folder.name;config=json.loads(self.manager.kernel.config.read_bytes())
        config.setdefault('qualification_proofs',{})[key]=dict(manifest_path=str(response),manifest_sha256=hashlib.sha256(response.read_bytes()).hexdigest(),
            issuer_public_key_hex=self.issuer,components=request['components'],exits=request['exits'])
        update_config(self.manager.kernel,config)
        scope_done=perf_counter()
        adopted=self.manager.kernel.rpc('operator','recovery-adopt',dict(proofRef=key))
        adopt_done=perf_counter()
        domain=self.manager.kernel.rpc('operator','domain')
        command=wire('controller-current-serving-'+domain['writerGeneration'],'SetDomainMode',
            dict(mode='SERVING',scopeRefs=[],reason='Current registered component proof',evidenceRefs=[ref(key)]),
            dict(domain=dict(ref=ref('d'),revision=domain['revision'])),self.deadline)
        from hosted_risk_recovery import OriginalRpcJournal
        journal=OriginalRpcJournal(self.manager.root/'controller/qualification-commands.db',self.manager.kernel.rpc)
        receipt=journal.rpc('operator','submit',dict(command=command))
        if receipt['status']!='COMMITTED':raise RuntimeError('CONTROLLER_SERVING_REJECTED:'+str(receipt))
        write(folder/'response-timings.json',dict(verifyAndScopeMilliseconds=round((scope_done-started)*1000),
            adoptMilliseconds=round((adopt_done-scope_done)*1000),servingMilliseconds=round((perf_counter()-adopt_done)*1000)))
        return dict(adopted=adopted,serving=receipt,request=str(folder/'request.json'),response=str(response))
