"""Restartable owner of the hosted gateway, Supervisors and private Worker channels."""
from contextlib import closing
import json
import os
from pathlib import Path
from multiprocessing.connection import Client, Listener
import secrets
import subprocess
import sys
from threading import Thread, Lock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'runtime'), str(ROOT / 'clients/python')]
from kernel_client import canonical, Kernel


class HostedRiskHost:
    """Trusted installation controller; the relay forwards authenticated B requests only."""
    def __init__(self, manager, original, event, target, selection, recovery_selection, inventory, service_root):
        self.manager, self.root = manager, Path(service_root)
        self.config = dict(manager={name: getattr(manager, name) for name in (
            'deadline', 'work_id', 'purpose', 'documents', 'queries', 'engine', 'engine_build',
            'profile', 'qualification', 'descriptors', 'environment', 'hosted_capabilities')},
            managerRoot=str(manager.root), original=original, event=event,
            predecessor=dict(root=str(manager.supervisor.root), image=str(manager.supervisor.image)),
            target={**{k: v for k, v in target.items() if k != 'supervisor'},
                    'root': str(target['supervisor'].root), 'image': str(target['supervisor'].image)},
            selection=selection, recoverySelection=recovery_selection, inventory=str(inventory),
            serviceRoot=str(service_root), database=str(manager.kernel.database), credentials=str(manager.kernel.config))
        self.config['candidateConfigDigest'] = manager.image_lease_config
        self.config['predecessor']['adapter'] = str(manager.supervisor.adapter)

    def _relay(self):
        try:
            with self.listener.accept() as connection:
                while True:
                    try:
                        packet = json.loads(connection.recv_bytes(1024 * 1024))
                    except EOFError:
                        return
                    try:
                        if set(packet) != {'role', 'method', 'args', 'witnesses', 'options'}:
                            raise ValueError('HOST_RELAY_PACKET')
                        if packet['method'] == '__image_identity__':
                            if packet['role'] != 'supervisor' or set(packet['args']) != {'image'}:
                                raise ValueError('IMAGE_LEASE_SCOPE')
                            lease = self.manager.image_leases[str(Path(packet['args']['image']).resolve())]
                            value = dict(lease.identity(), candidateConfigDigest=self.manager.image_lease_config)
                        elif packet['method']=='__start_guard_request__':
                            if packet['role']!='supervisor' or packet['options'] or set(packet['args'])!={'binding','dispatch'}:
                                raise ValueError('START_GUARD_RELAY_SCOPE')
                            value=self.manager.kernel.start_guard_request(packet['role'],packet['args'],packet['witnesses'])
                        else:
                            value = self.manager.kernel.rpc(packet['role'], packet['method'], packet['args'],
                                                            packet['witnesses'], **packet['options'])
                        response = dict(ok=value)
                    except Exception as error:
                        response = dict(error=str(error))
                    connection.send_bytes(canonical(response))
        except (OSError, EOFError):
            return
        finally:
            self.listener.close()

    def start(self, *, recover=False, cut=None, cut_id=None):
        generation = len(list(self.root.glob('host-*.json')))
        address = r'\\.\pipe\agentos-hosted-' + secrets.token_hex(16)
        key = secrets.token_bytes(32)
        self.listener = Listener(address, family='AF_PIPE', authkey=key)
        self.thread = Thread(target=self._relay, daemon=True)
        self.thread.start()
        config = self.root / ('host-' + str(generation) + '.json')
        if cut_id is not None and (not cut_id or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789-_' for c in cut_id)):
            raise ValueError('HOST_CUT_ID')
        config.write_bytes(canonical(dict(self.config, relay=address, authkey=key.hex(), recover=recover, cut=cut,cutId=cut_id)))
        self.log = (self.root / ('host-' + str(generation) + '.stderr')).open('xb')
        self.process = subprocess.Popen([sys.executable, '-I', '-B', __file__, str(config)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
            creationflags=subprocess.CREATE_NO_WINDOW)
        self.ready = self.receive()
        if self.ready.get('state') != 'READY':
            raise RuntimeError('HOST_START_FAILED:' + str(self.ready))
        return self.ready

    def receive(self):
        line = self.process.stdout.readline(1024 * 1024 + 1)
        if not line:
            raise RuntimeError('HOST_CONTROL_CLOSED:' + str(self.process.poll()))
        return json.loads(line)

    def begin(self, *, original_only=False):
        self.process.stdin.write(b'ORIGINAL\n' if original_only else b'START\n'); self.process.stdin.flush()
        response = self.receive()
        if response.get('state') != 'STARTED':
            raise RuntimeError('HOST_BEGIN_FAILED:' + str(response))
        return response

    def kill(self):
        self.process.kill(); self.process.wait(timeout=5)
        self._release()

    def _release(self):
        self.thread.join(timeout=5)
        for stream in (self.process.stdin, self.process.stdout, self.log):
            try:
                stream.close()
            except OSError:
                pass

    def close(self):
        self.process.stdin.write(b'CLOSE\n'); self.process.stdin.flush()
        response = self.receive()
        self.process.wait(timeout=10)
        self._release()
        if self.process.returncode != 0 or response.get('state') != 'CLOSED':
            raise RuntimeError('HOST_CLOSE_FAILED:' + str(response))
        return response


class KernelRelay:
    submit = Kernel.submit
    stop_result = Kernel.stop_result
    stop_rpc = Kernel.stop_rpc
    def start_guard_request(self,role,args,witnesses):
        return self.rpc(role,'__start_guard_request__',args,witnesses)

    def __init__(self, config):
        self.database, self.config = Path(config['database']), Path(config['credentials'])
        self.connection = Client(config['relay'], family='AF_PIPE', authkey=bytes.fromhex(config['authkey']))
        self.lock = Lock()

    def rpc(self, role, method, args=None, witnesses=None, **options):
        with self.lock:
            self.connection.send_bytes(canonical(dict(role=role, method=method, args=args or {},
                                                     witnesses=witnesses, options=options)))
            value = json.loads(self.connection.recv_bytes(1024 * 1024))
        if 'error' in value:
            raise RuntimeError(value['error'])
        return value['ok']


class Trace(list):
    def __init__(self, path):
        self.path = path
        super().__init__([json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else [])

    def append(self, item):
        with self.path.open('ab') as out:
            out.write(canonical(item) + b'\n'); out.flush(); os.fsync(out.fileno())
        super().append(item)


def child(config):
    from artifacts import Artifacts
    import capabilities
    from capabilities import describe
    from hosted_risk_process import HostedRiskProcess
    from hosted_risk_services import FixedRiskModelSource
    from hosted_risk_recovery import DurableHostedRiskEndpoints
    from reference_continuation import ReferenceContinuationManaged
    from reference_risk_executor import ReferenceRiskEndpoints
    from supervisor import Supervisor
    manager = object.__new__(ReferenceContinuationManaged)
    manager.__dict__.update(config['manager'])
    manager.root = Path(config['managerRoot'])
    manager.kernel = KernelRelay(config)
    service_ref=[None]
    def interrupt(point,detail):
        suffix=config.get('cutId')
        path=Path(config['serviceRoot'])/('host-loss-'+suffix+'.json' if suffix else 'host-loss-cut.json')
        if path.exists():return
        process=getattr(service_ref[0],'process',None)
        path.write_bytes(canonical(dict(point=point,detail=detail,hostPid=os.getpid(),servicePid=None if process is None else process.pid)))
        raise BaseException('HOST_PROCESS_LOSS_CUT')
    if config['cut'] in {'h08','h09','activate','claim','prepare-exit'}:
        rpc=manager.kernel.rpc
        def cut_rpc(role,method,args=None,witnesses=None,**options):
            result=rpc(role,method,args,witnesses,**options)
            kind=(args or {}).get('command',{}).get('payloadType')
            if ((config['cut']=='claim' and method=='claim' and result.get('newStartAllowed'))
                    or (config['cut']=='prepare-exit' and kind=='ObserveRun' and result.get('status')=='COMMITTED'
                        and args['command']['payload']['observation']=='NOT_STARTED')
                    or (config['cut'] in {'h08','h09','activate'} and isinstance(result,dict) and result.get('status')=='COMMITTED'
                        and kind=={'h08':'PrepareContinuation','h09':'CommitContinuation','activate':'ActivateBinding'}[config['cut']])):
                interrupt(config['cut'],dict(role=role,method=method,args=args,result=result))
            return result
        manager.kernel.rpc=cut_rpc
    def verified_image(image):
        image = Path(image).resolve()
        registered = capabilities.registered_image('agentscope/python' if image.is_relative_to(ROOT / '.tools/agentscope-images') else 'openjiuwen/python')
        if image != Path(registered['image']).resolve():
            raise ValueError('IMAGE_NOT_REGISTERED')
        identity = manager.kernel.rpc('supervisor', '__image_identity__', dict(image=str(image)))
        if identity['imageDigest'] != image.name or identity['candidateConfigDigest'] != config['candidateConfigDigest']:
            raise ValueError('IMAGE_LEASE_IDENTITY')
        return identity['imageDigest']
    capabilities.verify_image = verified_image
    manager.artifacts = Artifacts(manager.root / 'artifacts', 't', 'd', threaded=True)
    for name,descriptor in manager.artifacts.db.execute('SELECT id,descriptor FROM content WHERE work=? AND purpose=?',
                                                      (manager.work_id,manager.purpose)):
        value=json.loads(descriptor)
        if name in manager.descriptors and manager.descriptors[name]!=value:
            raise RuntimeError('HOSTED_ORIGINAL_ARTIFACT_CONFLICT')
        manager.descriptors[name]=value
    manager.events, manager.operations = [], []
    # The READ predecessor was fully cleaned before ownership migration. Restore
    # only its terminal metadata; no executable channel may be recreated for it.
    class TerminalPredecessor:
        root = Path(config['predecessor']['root'])
        image = Path(config['predecessor']['image'])
        adapter = Path(config['predecessor']['adapter'])
        def close(self):
            pass
    terminal = manager.kernel.rpc('supervisor', 'binding', dict(binding=config['original']['binding']))
    if terminal['admission'] != 'RETIRED':
        raise RuntimeError('HOSTED_READ_PREDECESSOR_NOT_RETIRED')
    manager.supervisor = TerminalPredecessor()
    predecessor = manager.supervisor
    target = config['target'].copy()
    target['supervisor'] = Supervisor(target.pop('root'), target.pop('image'), recovery_rpc=manager.kernel.rpc)
    manager.capabilities = describe(target['supervisor'])
    root = Path(config['serviceRoot'])
    source = ReferenceRiskEndpoints(config['predecessor']['image'], Path(config['inventory']), root / 'model-source.db')
    model = FixedRiskModelSource(root / 'model-source.db')
    if config['cut']=='prepare':
        prepare=target['supervisor'].prepare
        def cut_prepare(*args,**kwargs):
            value=prepare(*args,**kwargs);interrupt('prepare',dict(dispatch=args[0],receipt=value));return value
        target['supervisor'].prepare=cut_prepare
    endpoint = DurableHostedRiskEndpoints(manager, config['original'], config['event'], target,
        config['selection'], source, model, root / 'native-journal.db', lambda event: None)
    trace = Trace(root / 'host-services-trace.ndjson')
    service = HostedRiskProcess(manager, endpoint, config['inventory'], root, trace)
    service_ref[0]=service
    # Each replacement decision process gets a fresh stderr identity.
    service.pids = [json.loads(line)['pid'] for line in (root / 'host-processes.ndjson').read_bytes().splitlines()] if (root / 'host-processes.ndjson').exists() else []
    ready = dict(state='READY', hostPid=os.getpid(), channelsAtOpen=len(target['supervisor'].adapter_channels),
                 handlesAtOpen=len(target['supervisor'].processes))
    if config['recover'] is True:
        ready['retired'] = endpoint.retire_host_worker()
    print(canonical(ready).decode(), flush=True)
    control=sys.stdin.buffer.readline()
    if control not in (b'START\n',b'ORIGINAL\n'):
        raise RuntimeError('HOST_START_CONTROL')
    if config['cut']:
        if config['cut'] == 'active':
            start = manager.start
            def cut_start(run, boot):
                value = start(run, boot)
                interrupt('start-reply', dict(run=run, result=value))
                return value
            manager.start = cut_start
        elif config['cut'] == 'sent':
            invoke = model.invoke
            def cut_source(step, fact, request):
                value = invoke(step, fact, request)
                interrupt('model-source', dict(step=step, result=value))
                return value
            model.invoke = cut_source
        elif config['cut'] not in {'prepare','h08','h09','activate','claim','prepare-exit'}:
            raise ValueError('HOST_CUT_SCOPE')
    if control==b'ORIGINAL\n':
        endpoint.reconcile()
    elif config['recover'] and config['recover'] != 'transition':
        endpoint.continue_after_host_loss(config['recoverySelection'])
    service.start()
    with (root / 'host-processes.ndjson').open('ab') as out:
        out.write(canonical(dict(pid=service.process.pid, hostPid=os.getpid())) + b'\n')
    print(canonical(dict(state='STARTED', hostPid=os.getpid(), servicePid=service.process.pid)).decode(), flush=True)
    if sys.stdin.buffer.readline() != b'CLOSE\n':
        raise RuntimeError('HOST_CLOSE_CONTROL')
    service.close()
    final = dict(state='CLOSED', endpoint=endpoint.state, pids=service.pids,
                 trace=list(trace), channels=len(target['supervisor'].adapter_channels))
    predecessor.close(); target['supervisor'].close()
    manager.kernel.connection.close()
    print(canonical(final).decode(), flush=True)


if __name__ == '__main__':
    child(json.loads(Path(sys.argv[1]).read_bytes()))
