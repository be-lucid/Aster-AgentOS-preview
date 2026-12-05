"""Exact local deployment identity and conservative capability declaration."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def registered_image(engine='openjiuwen/python'):
    if engine=='agentscope/python':return json.loads((ROOT/'config/engine-profiles/agentscope-image.json').read_text(encoding='utf-8'))
    if engine!='openjiuwen/python':raise ValueError('ENGINE_NOT_REGISTERED')
    path=ROOT/'config/native-image.json'
    if not path.is_file():path=ROOT/'evidence/d4/native-image.json'
    return json.loads(path.read_text(encoding='utf-8'))
def verify_image(image):
    image=Path(image).resolve();manifest=registered_image('agentscope/python' if image.is_relative_to(ROOT/'.tools/agentscope-images') else 'openjiuwen/python')
    if image!=Path(manifest['image']).resolve():raise ValueError('IMAGE_NOT_REGISTERED')
    digest=hashlib.sha256(json.dumps(manifest['files'],sort_keys=True,separators=(',',':')).encode()).hexdigest()
    if digest!=image.name or digest!=manifest['digest']:raise ValueError('IMAGE_MANIFEST_CHANGED')
    expected={item['path'] for item in manifest['files']}
    # Resolve shared parent directories once. Ordinary file names cannot escape
    # a resolved parent; reparse-point files still require their own resolution.
    for name in expected:
        relative=Path(name)
        if relative.is_absolute() or '..' in relative.parts:raise ValueError('IMAGE_CONTENT_CHANGED:'+name)
    parents={str((image/entry['path']).parent) for entry in manifest['files']}
    def check_parent(parent):
        if not Path(parent).resolve().is_relative_to(image):raise ValueError('IMAGE_CONTENT_CHANGED:'+parent)
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(check_parent,parents))
    def check(item):
        path=image/item['path']
        stat=path.lstat()
        if getattr(stat,'st_file_attributes',0)&0x400:raise ValueError('IMAGE_CONTENT_CHANGED:'+item['path'])
        if stat.st_size!=item['bytes'] or sha(path)!=item['sha256']:raise ValueError('IMAGE_CONTENT_CHANGED:'+item['path'])
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(check,manifest['files']))
    actual=set()
    for directory,children,names in os.walk(image):
        for name in names:
            path=Path(directory)/name
            actual.add(path.relative_to(image).as_posix())
    if actual!=expected:raise ValueError('IMAGE_EXTRA_OR_MISSING_FILE')
    return digest
def describe(supervisor):
    sources={p.relative_to(ROOT).as_posix():sha(p) for p in sorted((ROOT/'runtime').glob('*.py'))}
    sources['runtime/win_job_backend.c']=sha(ROOT/'runtime/win_job_backend.c')
    sources['runtime/win_acl.h']=sha(ROOT/'runtime/win_acl.h')
    image_acl_batch=ROOT/'runtime/win_acl_batch.h'
    if image_acl_batch.is_file():sources['runtime/win_acl_batch.h']=sha(image_acl_batch)
    sources['runtime/start_guard_native.h']=sha(ROOT/'runtime/start_guard_native.h')
    operation_source=ROOT/'contracts/operation-contracts.json'
    if not operation_source.exists():operation_source=ROOT/'contracts/runtime-support.sql'
    sources[operation_source.relative_to(ROOT).as_posix()]=sha(operation_source)
    builds={name:sha(ROOT/name) for name in ['target/debug/kernel-host.exe','.tools/native-worker-backend/supervisor-backend.exe']}
    if (ROOT/'runtime/image_verifier.c').is_file():
        sources['runtime/image_verifier.c']=sha(ROOT/'runtime/image_verifier.c')
        builds['target/debug/image-verifier.dll']=sha(ROOT/'target/debug/image-verifier.dll')
    policy={'profile':'DEV_SYNTHETIC','tools':['READ_APPROVED_ARTIFACT','SEARCH_APPROVED_ARTIFACTS'],'provider':'HOST_ONLY_FIXED_DEEPSEEK_FLASH_TLS_NO_RETRY','workerCredentials':False,'ancestorAclWrites':False,'sharedAclSerialization':'SESSION_MUTEX_NON_INHERITED','networkCapabilities':[],'selfPipe':'PRIVATE_NAMED_PIPE_NO_SHARED_SOCKET','maxProcesses':4,'memoryBytes':1073741824,'maxArtifactBytes':1048576,'maxNativeResultBytes':65536,'maxNativeOperationsPerWork':128,'maxProviderCallsPerProbe':10}
    if image_acl_batch.is_file():policy['sharedImageAclUpdate']='BOUNDED_PER_SID_BATCH_LEGACY_MUTEX/1'
    value={'imageDigest':supervisor.image.name,'adapterDigest':supervisor.adapter.name,'sources':sources,'builds':builds,'policy':policy}
    key=hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    if supervisor.image.resolve().is_relative_to(ROOT/'.tools/agentscope-images'):
        value.update(qualificationKey=key,qualification='BLOCKED',engineNamespace='agentscope/python',capabilityVector={'identity':'DECLARED_ONLY','nativeResume':'UNSUPPORTED','federation':'UNSUPPORTED'},scope='MEASUREMENT_INPUT_NOT_QUALIFICATION')
        return value
    value.update(qualificationKey=key,qualification='BLOCKED',capabilityVector={'identity':'SUPPORTED_WITH_EVIDENCE_LOCAL_DEV','startDedup':'SUPPORTED_WITH_EVIDENCE','observe':'SUPPORTED_WITH_EVIDENCE_PRIVATE_OS_RECEIPT','cancelGranularity':'OWN_JOB_PROCESS_TREE','nativeResume':'UNSUPPORTED','continueAsNewRun':'SUPPORTED_WITH_EVIDENCE','occurrenceMapping':'SUPPORTED_WITH_EVIDENCE_HOST_B_REGISTRY','egressCoverage':'PARTIAL_KNOWN_TEMPLATE_ONLY','quotaMetering':'DEV_CALL_COUNT_NOT_CURRENCY','evidenceProvenance':'HOST_OS_AND_B_TYPED','federation':'UNSUPPORTED','recoveryQuery':'D3_ORIGINAL_QUERY_ONLY'},sensitivePaths={'fixedReadSearch':'SUPPORTED_WITH_EVIDENCE','hostModelProxy':'SUPPORTED_WITH_EVIDENCE','newDirectLoopback':'NO_CONNECTION_WITH_HOST_POSITIVE_CONTROL','workerAuthorityAndCredentials':'DENIED_WITH_EVIDENCE','hostSharedPairReconnectAbuse':'REMOVED_NO_SHARED_SOCKET','arbitraryPythonPrivateSDK':'UNSUPPORTED','browserMCPWMI':'UNSUPPORTED'})
    return value
