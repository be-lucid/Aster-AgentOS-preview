"""Reconstruct a lost installation controller from protected original scope."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import secrets
from threading import RLock
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor,as_completed
from time import perf_counter

from kernel_client import canonical, Kernel
from installation_manifest import pinned_manifest,require_execution_admission


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def acquire_image_leases(install,candidate,*,observer=None):
    from image_lease import VerifiedImageLease
    from image_lease_native import load_backend
    native=load_backend(candidate)
    from time import perf_counter_ns
    def measured(image,phase,started,error=None):
        if observer is not None:
            try:observer.record(str(image),phase,perf_counter_ns()-started,error_type=error)
            except Exception:pass  # Diagnostics cannot bypass original validation.
    requests=[]
    for relative in candidate['images'].values():
        indexing=perf_counter_ns()
        image=(install/relative).resolve()
        if not image.is_relative_to(install/'.tools'):raise RuntimeError('CONTROLLER_IMAGE_SCOPE')
        expected={name[len(relative)+1:]:value for name,value in candidate['files'].items() if name.startswith(relative+'/')}
        if not expected:raise RuntimeError('CONTROLLER_EMPTY_IMAGE')
        requests.append((image,expected))
        measured(image,'image.expected_index',indexing)
    leases={};errors=[]
    waiting=perf_counter_ns()
    with ThreadPoolExecutor(max_workers=2) as pool:
        options={'observer':observer} if observer is not None else {}
        if native is not None:options['native_backend']=native
        futures={pool.submit(VerifiedImageLease,image,expected,**options):str(image) for image,expected in requests}
        for future in as_completed(futures):
            try:leases[futures[future]]=future.result()
            except BaseException as error:errors.append(error)
    measured('controller-all-images','image.pool_wait',waiting,type(errors[0]).__name__ if errors else None)
    if errors:
        for lease in leases.values():lease.close()
        raise errors[0]
    return leases


def credential_scope_digest(config):
    scope=deepcopy(config)
    for credential in scope['credentials']:
        credential.pop('token_hash',None)
    return hashlib.sha256(canonical(scope)).hexdigest()


def rotate_credentials(config, expected_scope):
    if credential_scope_digest(config)!=expected_scope:
        raise RuntimeError('CONTROLLER_AUTH_SCOPE_CHANGED')
    updated=deepcopy(config);tokens={}
    for credential in updated['credentials']:
        logical=credential['logical_client']
        alias=logical[len('d4-host-'):] if logical.startswith('d4-host-') else 'logical:'+logical
        if alias in tokens:raise RuntimeError('CONTROLLER_DUPLICATE_CLIENT')
        token=secrets.token_hex(32);tokens[alias]=token
        credential['token_hash']=hashlib.sha256(token.encode()).hexdigest()
    return updated,tokens

def checkpoint_scope(saved,config):
    actual=credential_scope_digest(config)
    if actual not in {saved['credentialScopeDigest'],saved.get('pendingCredentialScopeDigest')}:
        raise RuntimeError('CONTROLLER_AUTH_SCOPE_CHANGED')
    return actual


def checkpoint_controller(host, manifest,*,purchase_required=False,signed_billing_required=False):
    manager=host.manager;manifest,candidate,pin=pinned_manifest(manifest)
    value=dict(version='host-controller-recovery/1',candidateManifest=str(manifest),candidateManifestSha256=pin,
        candidateConfigDigest=manager.image_lease_config,hostConfig=host.config,
        credentialScopeDigest=credential_scope_digest(json.loads(manager.kernel.config.read_bytes())),
        controllerPid=os.getpid(),writerPid=manager.kernel.process.pid,
        writerGeneration=manager.kernel.rpc('operator','domain')['writerGeneration'])
    from purchase_installation_pin import capture_purchase_installation
    pin=capture_purchase_installation(manager.root,required=purchase_required,signed_required=signed_billing_required)
    if pin is not None:value['purchaseInstallationPin']=pin
    cold=manager.host_cold_fixture
    value['coldActors']=dict(D=dict(pid=cold.d.child.pid,instanceNonce=cold.ready['instanceNonce']),
                            SOURCE=dict(pid=cold.source.child.pid))
    path=host.root/'controller-checkpoint.json'
    with path.open('xb') as out:
        out.write(canonical(value));out.flush();os.fsync(out.fileno())
    return path


def restore_controller(checkpoint):
    from artifacts import Artifacts
    from image_lease import VerifiedImageLease
    from reference_continuation import ReferenceContinuationManaged
    checkpoint=Path(checkpoint).resolve();saved=json.loads(checkpoint.read_bytes())
    if saved['version']=='host-controller-recovery/2':
        from controller_lifecycle import CheckpointStore
        saved=CheckpointStore(checkpoint.parent,create=False).load(checkpoint)
    if saved['version'] not in ('host-controller-recovery/1','host-controller-recovery/2'):
        raise RuntimeError('CONTROLLER_INSTALLATION_CHANGED')
    manifest,candidate,_=require_execution_admission(saved['candidateManifest'],saved['candidateManifestSha256'])
    if candidate['configDigest']!=saved['candidateConfigDigest']:
        raise RuntimeError('CONTROLLER_INSTALLATION_CHANGED')
    install=Path(candidate['root']).resolve();config=saved['hostConfig'];root=Path(config['managerRoot']).resolve()
    checkpoint_parent=root/('services' if saved['version']=='host-controller-recovery/1' else 'controller/checkpoints')
    if (not root.is_relative_to(install/'evidence') or checkpoint.parent!=checkpoint_parent
            or Path(config['database']).resolve()!=root/'authority/b.db'
            or Path(config['credentials']).resolve()!=root/'authority/credentials.json'
            or Path(config['serviceRoot']).resolve()!=root/'services'):
        raise RuntimeError('CONTROLLER_PATH_SCOPE')
    from installation_security import assert_secret_path,atomic_write_secret
    assert_secret_path(config['credentials'])
    credentials=json.loads(Path(config['credentials']).read_bytes())
    updated,tokens=rotate_credentials(credentials,checkpoint_scope(saved,credentials))
    saved.pop('pendingCredentialScopeDigest',None)
    leases={};manager=None;kernel=None
    try:
        # No B transport or new authority use is opened until actual SDK bytes
        # have been reverified and fresh OS read leases have been acquired.
        from image_lease_timing import ImageLeaseTimings
        observer=ImageLeaseTimings('restore-after-'+str(saved['writerGeneration']))
        started=perf_counter()
        try:
            from image_lease_continuity import borrow_from_parent
            leases=borrow_from_parent(checkpoint,candidate,observer)
            if leases is None:leases=acquire_image_leases(install,candidate,observer=observer)
        finally:
            # Keep timings on both success and failure, before opening B. They
            # never certify image contents or change a business deadline.
            try:
                path=root/'controller'/('image-lease-after-'+str(saved['writerGeneration'])+'-'+secrets.token_hex(6)+'.json')
                with path.open('x',encoding='utf-8') as out:json.dump(observer.snapshot(),out,indent=2)
            except Exception:pass
        verified=perf_counter()
        manager=object.__new__(ReferenceContinuationManaged)
        manager.__dict__.update(config['manager']);manager.root=root
        manager.artifacts=Artifacts(root/'artifacts','t','d',threaded=True)
        manager.events=[];manager.operations=[]
        manager.supervisor=SimpleNamespace(**{name:Path(config['predecessor'][name]) for name in ('root','image','adapter')})
        manager.image_leases=leases;manager.image_lease_config=candidate['configDigest']
        kernel=object.__new__(Kernel)
        kernel.root=root/'authority';kernel.config=Path(config['credentials']);kernel.database=Path(config['database'])
        kernel.tokens=tokens;kernel.transport_lock=RLock();kernel.observations=None
        if hasattr(kernel,'initialize_service_owners'):
            kernel.initialize_service_owners()
        else:
            kernel.risk_services=None;kernel.risk_reviewer=None
        kernel.command_line=[str(install/'target/debug/kernel-host.exe'),str(kernel.database),str(kernel.config)]
        # Scope is unchanged; only bearer token hashes rotate. Original request
        # replay therefore retains the same logical client and inbox identity.
        atomic_write_secret(kernel.config,canonical(updated))
        manager.kernel=kernel;kernel._open_transport(kernel.command_line)
        domain=kernel.rpc('operator','domain')
        if domain['mode']!='RECOVERY_ONLY' or int(domain['writerGeneration'])<=int(saved['writerGeneration']):
            raise RuntimeError('CONTROLLER_COLD_WRITER_REQUIRED')
        timings=root/'controller'/('recovery-timings-'+domain['writerGeneration']+'.json');timings.parent.mkdir(exist_ok=True)
        with timings.open('xb') as out:out.write(canonical(dict(leasesMilliseconds=round((verified-started)*1000),
            authorityMilliseconds=round((perf_counter()-verified)*1000))))
        return manager,candidate,config,saved
    except BaseException:
        if kernel is not None and hasattr(kernel,'process'):kernel.close()
        if manager is not None and hasattr(manager,'artifacts'):manager.artifacts.close()
        for lease in leases.values():lease.close()
        raise


def close_controller(manager):
    try:
        manager.kernel.close()
    finally:
        manager.artifacts.close()
        for lease in manager.image_leases.values():lease.close()


def adopt_controller_recovery(manager,candidate,saved,actor_exits):
    """Adopt a fresh local proof after real old actor exits and reconciliation.

    The caller supplies owned-process wait receipts. This does not issue formal
    qualification or switch the domain back to business execution.
    """
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime,timedelta,timezone
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import subprocess
    root=manager.root
    for role in ('WRITER','D'):
        original=actor_exits[role]
        expected=saved['writerPid'] if role=='WRITER' else saved['coldActors']['D']['pid']
        if original['pid']!=expected or not original['waitCompleted']:
            raise RuntimeError('CONTROLLER_ACTOR_EXIT_REQUIRED')
    source_process=subprocess.Popen([str(Path(candidate['root'])/'target/debug/synthetic-source.exe'),str(root/'cold-source.db')],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        source_process.stdin.write(canonical(dict(op='resume-admission',fence='2'))+b'\n');source_process.stdin.flush()
        if json.loads(source_process.stdout.readline())!={'ok':{'resumed':True}}:
            raise RuntimeError('CONTROLLER_SOURCE_FENCE')
        config=json.loads(manager.kernel.config.read_bytes());config['sender_fence']=2
        manager.kernel.config.write_bytes(canonical(config))
        basis=manager.kernel.rpc('operator','recovery-basis')
        components={role:dict(kind=role,database=str(root/filename)) for role,filename in [('D','cold-d.db'),('SOURCE','cold-source.db')]}
        exe=Path(candidate['root'])/'target/debug/recovery-component-snapshot.exe'
        with ThreadPoolExecutor(max_workers=2) as pool:
            snapshots=dict(zip(components,pool.map(lambda c:json.loads(subprocess.check_output([exe,c['kind'],c['database']],timeout=10)),components.values())))
        exits={}
        for role in ('WRITER','D'):
            path=root/('controller-exit-'+role+'.json')
            nonce=secrets.token_hex(32) if role=='WRITER' else saved['coldActors']['D']['instanceNonce']
            body=dict(version='recovery-actor-exit-1',role=role,installationId=basis['installationId'],
                writerGeneration=saved['writerGeneration'],pid=str(actor_exits[role]['pid']),instanceNonce=nonce,
                waitCompleted=True,profile='OWNED_PROCESS_TREE')
            with path.open('xb') as out:out.write(canonical(body))
            exits[role]=dict(path=str(path),sha256=sha(path))
        now=datetime.now(timezone.utc)
        statement=dict(version='requalification-1',purpose='SERVING',basis=basis,scope='DEV_REGISTERED',
            notBefore=(now-timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%S.000Z'),notAfter=manager.deadline,
            newSenderFence='2',components=snapshots,exits={k:v['sha256'] for k,v in exits.items()})
        signer=Ed25519PrivateKey.generate();name='controller-rebuilt-image-qualification'
        path=root/(name+'.json');signature=signer.sign(b'agentos-recovery/1\0'+hashlib.sha256(canonical(statement)).digest())
        with path.open('xb') as out:out.write(canonical(dict(statement=statement,signature=signature.hex())))
        config.setdefault('qualification_proofs',{})[name]=dict(manifest_path=str(path),manifest_sha256=sha(path),
            issuer_public_key_hex=signer.public_key().public_bytes_raw().hex(),components=components,exits=exits)
        manager.kernel.config.write_bytes(canonical(config))
        adopted=manager.kernel.rpc('operator','recovery-adopt',dict(proofRef=name))
        if adopted['state']!='ADOPTED' or adopted['qualificationCeiling']!='DEV_REGISTERED':
            raise RuntimeError('CONTROLLER_QUALIFICATION_REQUIRED')
        return dict(adopted=adopted,proof=str(path),sourceFence=snapshots['SOURCE']['gate'],basis=basis)
    finally:
        source_process.stdin.close()
        try:source_process.wait(timeout=5)
        except subprocess.TimeoutExpired:source_process.kill();source_process.wait(timeout=5)
        source_process.stdout.close()
