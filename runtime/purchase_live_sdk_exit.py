"""Unprivileged capture for a predeclared, independently signed live SDK exit.

The outer original parent collects retained handles before SDK-only failure.
This helper neither signs qualification nor claims that parent/writer/D died.
"""
from contextlib import closing
from pathlib import Path
import hashlib,json,os,sqlite3,subprocess
from kernel_client import canonical,ref

LIVE='ORIGINAL_DISPOSITION_LIVE_SDK_EXIT'

def read(path):return json.loads(Path(path).read_bytes())
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def ro(path):return sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)

def declared_live_predecessor(profile,binding):
    """Resolve only the original LIVE hop or the explicit two-exit finite route."""
    base=profile.get('nativeContinuation',{});configs=[base,*base.get('successors',[])]
    old=[v for v in configs if v.get('targetRunId','')+':0'==binding]
    following=[v for v in base.get('successors',[]) if v.get('oldBinding')==binding and v.get('recoveryPurpose')==LIVE]
    if len(old)!=1 or len(following)!=1:return None
    predecessor,successor=old[0],following[0]
    if predecessor==base:return predecessor,successor
    chain=base.get('liveSdkExitChain')
    if (chain!=['p-as-disposition','p-as-disposition-2'] or base.get('targetRunId')!=chain[0]
            or predecessor.get('targetRunId')!=chain[1] or predecessor.get('oldBinding')!=chain[0]+':0'
            or predecessor.get('recoveryPurpose')!=LIVE or successor.get('targetRunId')!='p-as-disposition-3'
            or successor.get('rootBinding')!=base.get('oldBinding')):return None
    return predecessor,successor

def capture_live_sdk_exit(service,runtime,collector_path=None):
    """Return unsigned evidence only after the original local terminal projection.

    Caller must retain this exact runtime and its Supervisor. The caller's
    outer parent, not an SDK frame, supplied the collector. Core independently
    validates OS liveness and all pinned native/B records at admission.
    """
    from purchase_native_runtime import checked_receipt
    target=runtime.journal.get('target');started=runtime.journal.get('started')
    if not target or not started or runtime.supervisor is None:return None
    original_run=runtime.config['targetRunId'];binding=target['binding']
    choices=[v for v in service.profile['nativeContinuation'].get('successors',[]) if v.get('oldBinding')==binding and v.get('recoveryPurpose')==LIVE]
    if len(choices)!=1:return None
    expected=service.root/'live-sdk-exit'/original_run/'collector.json'
    path=expected if collector_path is None else Path(collector_path)
    if path.resolve()!=expected.resolve() or not path.is_file():return None
    record=read(path);checkpoint=read(record['checkpoint']['path'])
    if (record.get('version')!='live-parent-sdk-exit/1' or record.get('oldBinding')!=ref(binding)
            or record.get('beforeActors')!=record.get('afterActors')
            or record.get('policyBefore')!=record.get('policyAfter')
            or record.get('policyBefore',{}).get('sequence')!=0
            or checkpoint['controllerPid']!=os.getpid()
            or int(record['beforeActors']['WRITER']['pid'])!=service.manager.kernel.process.pid
            or sha(record['checkpoint']['path'])!=record['checkpoint']['sha256']
            or checkpoint['application']['purchaseNativeRuntime'].get('target')!=target
            or checkpoint['application']['purchaseNativeRuntime'].get('started')!=started
            or str(record['sdk']['pid'])!=str(started['pid'])
            or record['sdk']['creationTime']!=started['creationTime']
            or record['sdk'].get('handlePinnedBeforeExit') is not True
            or record['sdk'].get('waitCompleted') is not True):return None
    if runtime.journal.get('failure-intent') is None:runtime.latch('failure-intent',dict(reason='SDK_ONLY_LIVE_PARENT_EXIT',collectorSha256=sha(path)))
    if runtime.journal.get('failed-exit') is None:runtime.recover_failure()
    failed=runtime.journal.get('failed-exit')
    if not failed or not checked_receipt(failed['receipt'],started):return None
    with closing(ro(service.manager.kernel.database)) as db:
        db.execute('BEGIN')
        current=db.execute("SELECT writer_generation,mode FROM domain_state WHERE tenant_id='t' AND domain_id='d'").fetchone()
        row=db.execute("SELECT b.admission,b.desired_mode,h.observation,h.result,h.slot_state,h.body FROM run_bindings b JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id='t' AND b.domain_id='d' AND b.binding_id=?",(binding,)).fetchone()
        if (current!=(int(checkpoint['writerGeneration']),'RECOVERY_ONLY')
                or row is None or row[:5]!=('RETIRED','STOP','EXITED','FAILED','RELEASED')
                or json.loads(row[5]).get('processIdentity')!=dict(pid=str(started['pid']),creationTime=started['creationTime'])
                or db.execute("SELECT 1 FROM attempts WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action' AND purpose='QUERY'").fetchone()):return None
        c=db.execute("SELECT digest FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 ORDER BY rowid DESC LIMIT 1",(current[0],)).fetchone()
        if c is None:return None
        current_digest=c[0]
    saved=checkpoint;manifest=Path(saved['candidateManifest']);candidate=read(manifest)
    executable=Path(candidate['root'])/'target/debug/recovery-component-snapshot.exe'
    purchase=service.root.resolve();supervisor=Path(runtime.supervisor.root)/'supervisor.db'
    private=Path(runtime.supervisor.row(target['prepare'])[2]);exit_path=private/'os-receipt.json'
    exit_receipt=read(exit_path)
    if not checked_receipt(exit_receipt,started) or exit_receipt!=failed['receipt']:return None
    registrations=dict(d=('D',purchase/'d.db'),source=('SOURCE',purchase/'source.db'),supervisor=('SUPERVISOR',supervisor))
    values={name:dict(database=str(database),snapshot=json.loads(subprocess.check_output([str(executable),kind,str(database)],timeout=10))) for name,(kind,database) in registrations.items()}
    profile_path=Path(service.manager.root)/'purchase-installation.json'
    if saved.get('purchaseInstallationPin',{}).get('sourceSha256')!=sha(profile_path):return None
    authority=service.manager.kernel.rpc('operator','recovery-basis')
    return dict(collector=dict(path=str(path.resolve()),sha256=sha(path)),installationProfile=dict(path=str(profile_path.resolve()),sha256=sha(profile_path)),
        currentCDigest=current_digest,authorityTables=authority['ledger']['tables'],exit=dict(path=str(exit_path.resolve()),sha256=sha(exit_path)),targetRunId=choices[0]['targetRunId'],**values)
