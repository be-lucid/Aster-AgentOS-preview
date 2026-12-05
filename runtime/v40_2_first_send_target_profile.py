"""Public installer declaration for a submit-capable WORK_CONTINUATION.

Distinct from ADR008's query-only profile. Independent inbox approval precedes
catalog adoption by the Service; this module holds no signing key.
"""
from copy import deepcopy
from pathlib import Path
from kernel_client import ref,extension_wire
from hetero_managed import typed
import hashlib,json

KEY_FIELDS=('deploymentRevision','scopeRef','operationContractRefs','providerProfileRef','environmentDigest','policyDigest','identityPolicyRevision','testedCapabilities')
OWNER='logical:purchase-owner'
def declare_target(profile,root,engine,qualification):
    c=profile['firstSendContinuation'];q=qualification
    try:
        from purchase_disposition_slots import _strict_point
        public=bytes.fromhex(profile['qualificationIssuer'])
        if len(public)!=32 or not _strict_point(public):raise ValueError()
        expected=typed('QUALIFICATION',dict(profileDigest=typed('ENGINE_PROFILE',engine),**{k:q[k] for k in KEY_FIELDS}))
        valid=(engine['profileRef']==ref(c['targetProfile']) and engine['engineNamespace']=='openjiuwen/python'
            and engine['executionMode']=='HOSTED_ENGINE' and engine['operationContractRefs']==[ref('synthetic.purchase.submit.1')]
            and q['profileRef']==engine['profileRef'] and q['assessorRef']==ref('quote-certifier')
            and q['status']=='DEV_BOUNDED' and q['key']==expected and q['operationContractRefs']==engine['operationContractRefs']
            and bool(q['caseResultRefs']) and bool(q['testedCapabilities']) and q['deploymentRevision']=='0')
    except (KeyError,TypeError,ValueError):valid=False
    if not valid:raise ValueError('FIRST_SEND_TARGET_DECLARATION_SCOPE')
    result=deepcopy(profile);target=result['firstSendContinuation'];root=Path(root).resolve()
    target.update(profile=deepcopy(engine),qualificationRecord=deepcopy(q),image=str(Path(profile['image']).resolve()),
        inputRefs=dict(r5Ref=ref('p-first-send-r5'),specRef=ref('p-first-send-spec')),
        proofSlot=dict(binding=c['targetRunId']+':0',operation='PURCHASE_EXECUTE',manifest_path=str(root/'controller/purchase/first-send-target/combination-proof-prepare.json'),manifest_sha256='',issuer_public_key_hex=profile['qualificationIssuer'],egress_ref='purchase-egress',source_account_ref='synthetic-account'))
    target['successorSlots']=[dict(target['proofSlot'],binding=c['targetRunId']+'-g'+str(g)+':0',manifest_path=str(root/('controller/purchase/first-send-target-g'+str(g))/'combination-proof-prepare.json')) for g in range(4,9)]
    return result

def register_target(kernel,profile,commands):
    c=profile['firstSendContinuation'];p=c['profile'];q=c['qualificationRecord'];result={};deployment=p['deploymentRef']['objectId']
    for stage,role,kind,payload,entries,witnesses in (
        ('register',OWNER,'RegisterEngineProfile',dict(profile=p),dict(deployment=(deployment,0)),{'engine-attestations':{'engine:'+p['profileRef']['objectId']:dict(profile=p,deploymentRevision='0',releaseRef=p['applicationReleaseRef'],available=True)}}),
        ('qualify','logical:quote-certifier','RecordQualification',dict(qualification=q),dict(deployment=(deployment,0),qualificationHead=(q['scopeRef']['objectId'],0)),{'qualification-attestations':{'qualification:'+q['qualificationRef']['objectId']:dict(qualification=q,assessorRef=q['assessorRef'],available=True)}})):
        name='purchase-first-send-catalog-'+stage;key='command:'+role+':'+name
        if commands.known(key):receipt=commands.replay(key)
        else:
            domain=kernel.rpc(role,'domain');versions=dict(domain=dict(ref=ref('d'),revision=domain['revision']),**{k:dict(ref=ref(v[0]),revision=str(v[1])) for k,v in entries.items()})
            command=extension_wire(name,kind,'hetero-1',ref('d'),payload,versions,q['validUntil'])
            receipt=commands.rpc(role,'submit',dict(command=command),witnesses)
        if receipt['status']!='COMMITTED':raise RuntimeError('FIRST_SEND_TARGET_CATALOG_REJECTED:'+str(receipt))
        result[stage]=receipt['result']
    return result

def build_declaration(profile,root,candidate):
    """Describe the actual installed image/adapter; never invent a VCS commit."""
    from datetime import datetime,timezone
    from email.parser import Parser
    from hetero_managed import artifact
    install=Path(candidate['root']);image=Path(profile['image'])
    manifest=install/'config/native-image.json';metadata=image/'packages/openjiuwen-0.1.19.dist-info/METADATA'
    info=Parser().parsestr(metadata.read_text(encoding='utf-8'))
    sources=[install/p for p in ['runtime/worker_boot.py','runtime/worker_boundary_probes.py','clients/python/agentos_contracts.py','runtime/adapter_v40.py','runtime/delivery_workflow.py','runtime/purchase_workflow.py']]
    adapter=hashlib.sha256(b''.join(p.read_bytes() for p in sources)).hexdigest()
    host=hashlib.sha256((install/'target/debug/kernel-host.exe').read_bytes()).hexdigest()
    build=typed('APPLICATION_RELEASE',dict(image=image.name,adapter=adapter,host=host));scope=ref('p-first-send-fixed-scope')
    evidence=[ref('first-send-sdk-fixed-dev-baseline')]
    caps={n:dict(state='UNSUPPORTED' if n in ('nativeResume','federation') else 'SUPPORTED_WITH_EVIDENCE',scopeRef=scope,evidenceRefs=[] if n in ('nativeResume','federation') else evidence,limitationCodes=['FIXED_TEMPLATE_DEV_ONLY']) for n in 'identity startDedup observe cancelGranularity nativeResume occurrenceMapping egressCoverage quotaMetering evidenceProvenance federation recoveryQuery'.split()}
    package=artifact('p-first-send-installed-image',manifest);dependencies=artifact('p-first-send-image-dependencies',manifest)
    repo=info.get('Home-page') or json.loads((metadata.parent/'direct_url.json').read_bytes())['url']
    p=dict(profileRef=ref(profile['firstSendContinuation']['targetProfile']),deploymentRef=ref('p-first-send-deployment'),engineNamespace='openjiuwen/python',language='python',sdkIdentity=dict(repositoryUrl=repo,commit=None,releaseLabel=info['Version'],packageArtifactRef=package,interpreterArtifactRef=artifact('p-first-send-python',image/'python/python.exe'),dependencyManifestRef=dependencies),hostBuild=build,adapterBuild=build,applicationReleaseRef=ref('p-first-send-installed-release'),protocolDigests=[typed('APPLICATION_RELEASE',dict(heteroSchema=hashlib.sha256((install/'contracts/hetero/commands.schema.json').read_bytes()).hexdigest()))],executionMode='HOSTED_ENGINE',capabilityVector=caps,supportedCheckpointFormats=[],operationContractRefs=[ref('synthetic.purchase.submit.1')],policyDigest=build,environmentContractRef=ref('owned-appcontainer-fixed-purchase'),dependencyManifestRef=dependencies,limitations=['DEV_BOUNDED fixed original purchase only; installed image identity, no asserted source commit; no native resume or federation; original fact/approval/Work deadlines apply'])
    p['sdkIdentity']['sourceKind']='PACKAGE_SNAPSHOT'
    q=dict(qualificationRef=ref('p-first-send-dev-qualification'),profileRef=p['profileRef'],deploymentRevision='0',scopeRef=scope,operationContractRefs=p['operationContractRefs'],providerProfileRef=ref('p-first-send-no-sdk-provider'),environmentDigest=build,policyDigest=build,identityPolicyRevision='0',testedCapabilities=[n for n,v in caps.items() if v['state']=='SUPPORTED_WITH_EVIDENCE'],caseResultRefs=evidence,assessorRef=ref('quote-certifier'),assessedAt=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z'),validUntil=profile['credentialExpiry'],status='DEV_BOUNDED')
    q['key']=typed('QUALIFICATION',dict(profileDigest=typed('ENGINE_PROFILE',p),**{k:q[k] for k in KEY_FIELDS}))
    return declare_target(profile,root,p,q)
