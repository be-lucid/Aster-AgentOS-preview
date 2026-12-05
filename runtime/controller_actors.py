"""Private late-actor handshake: a retained OS pin precedes business use."""
from copy import deepcopy
from pathlib import Path
import hashlib,json,queue,threading
import secrets
from types import SimpleNamespace
from kernel_client import canonical

class PinnedActors:
    def __init__(self,actors,generation,checkpoint_store,pin_factory):
        self.actors=deepcopy(actors);self.generation=str(generation);self.store=checkpoint_store;self.factory=pin_factory;self.pins={}
        try:
            for role,actor in actors.items():self.pins[role]=pin_factory(actor['pid'])
        except BaseException:self.close();raise
    def register(self,message):
        if message.get('operation')!='register-actors' or str(message.get('writerGeneration'))!=self.generation:raise RuntimeError('ACTOR_GENERATION_SCOPE')
        path=Path(message['checkpoint']);saved=self.store.load(path)
        if hashlib.sha256(path.read_bytes()).hexdigest()!=message['checkpointSha256'] or str(saved['writerGeneration'])!=self.generation:raise RuntimeError('ACTOR_CHECKPOINT_SCOPE')
        actors=message['actors']
        if actors!=saved['runtimeActors'] or any(actors.get(role)!=actor for role,actor in self.actors.items()):raise RuntimeError('ACTOR_IDENTITY_CHANGED')
        additions=set(actors)-set(self.actors)
        sdk_roles={role for role in additions if role.startswith('PURCHASE_SDK_')}
        native_roles={role for role in additions if role.startswith('PURCHASE_NATIVE_')}
        if additions-{'PURCHASE_D','PURCHASE_SOURCE','SUPERVISOR'}-sdk_roles-native_roles:raise RuntimeError('ACTOR_ROLE_SCOPE')
        if 'SUPERVISOR' in additions and actors['SUPERVISOR']['pid']!=saved.get('controllerPid'):raise RuntimeError('ACTOR_SUPERVISOR_SCOPE')
        opened={}
        try:
            for role in sorted(additions):
                actor=actors[role]
                if type(actor.get('pid')) is not int or actor['pid']<=0 or not actor.get('instanceNonce'):raise RuntimeError('ACTOR_PROCESS_IDENTITY')
                opened[role]=self.factory(actor['pid'])
                if role in sdk_roles:
                    descriptors=saved['application']['qualification'].get('firstSendSupervisors',[])
                    original=saved['application']['qualification'].get('purchaseSupervisor')
                    if original:descriptors=[*descriptors,original]
                    matches=[v for v in descriptors if 'PURCHASE_SDK_'+hashlib.sha256(v['binding'].encode()).hexdigest()[:16]==role and v.get('started')]
                    if (len(matches)!=1 or int(matches[0]['started']['pid'])!=actor['pid']
                        or matches[0]['started']['creationTime']!=actor.get('creationTime')
                        or getattr(opened[role],'creation_time',None)!=actor['creationTime']):raise RuntimeError('ACTOR_SDK_CREATION_SCOPE')
                if role in native_roles:
                    descriptors=saved['application']['qualification'].get('nativeSupervisors',[])
                    matches=[v for v in descriptors if 'PURCHASE_NATIVE_'+hashlib.sha256(v['binding'].encode()).hexdigest()[:16]==role and v.get('started')]
                    if (len(matches)!=1 or int(matches[0]['started']['pid'])!=actor['pid'] or matches[0]['started']['creationTime']!=actor.get('creationTime')
                            or getattr(opened[role],'creation_time',None)!=actor['creationTime']):raise RuntimeError('ACTOR_NATIVE_CREATION_SCOPE')
        except BaseException:
            for pin in opened.values():pin.close()
            raise
        self.pins.update(opened);self.actors=deepcopy(actors)
        return dict(operation='actors-registered',checkpointSha256=message['checkpointSha256'])
    def exit_receipts(self):return {role:dict(pin.wait(),instanceNonce=self.actors[role].get('instanceNonce')) for role,pin in self.pins.items()}
    def adopt_created(self,actors,pins):
        if set(actors)-{'PURCHASE_D','PURCHASE_SOURCE'} or set(actors)!=set(pins):raise RuntimeError('ACTOR_CREATION_SCOPE')
        if any(role in self.actors and self.actors[role]!=actor for role,actor in actors.items()):raise RuntimeError('ACTOR_IDENTITY_CHANGED')
        for role,actor in actors.items():
            if role not in self.actors:self.actors[role]=deepcopy(actor);self.pins[role]=pins[role]
            else:pins[role].close()
    def close(self):
        for pin in self.pins.values():pin.close()
        self.pins={}

class ActorChannel:
    def __init__(self,lifecycle):self.lifecycle=lifecycle;self.replies=queue.Queue();self.pending=None;self.output_lock=threading.Lock()
    def register(self):
        lifecycle=self.lifecycle
        # Block periodic publication until the exact checkpoint has been pinned.
        with lifecycle.lock:
            path=lifecycle.refresh();saved=lifecycle.store.load(path);digest=hashlib.sha256(path.read_bytes()).hexdigest()
            request=dict(operation='register-actors',writerGeneration=saved['writerGeneration'],checkpoint=str(path),checkpointSha256=digest,actors=saved['runtimeActors'])
            self.pending=digest
            with self.output_lock:print(canonical(request).decode(),flush=True)
            try:reply=self.replies.get(timeout=15)
            except queue.Empty:raise RuntimeError('ACTOR_PIN_ACK_TIMEOUT')
            finally:self.pending=None
            if reply!=dict(operation='actors-registered',checkpointSha256=digest):raise RuntimeError('ACTOR_PIN_ACK_SCOPE')
            return dict(checkpoint=str(path),checkpointSha256=digest,writerGeneration=saved['writerGeneration'],actors=saved['runtimeActors'])
    def accept(self,reply):
        if self.pending is None or reply!=dict(operation='actors-registered',checkpointSha256=self.pending):raise RuntimeError('ACTOR_PIN_ACK_SCOPE')
        self.replies.put(reply)
    def rpc(self,operation,**payload):
        with self.lifecycle.lock:
            path=self.lifecycle.refresh();saved=self.lifecycle.store.load(path)
            key=secrets.token_hex(16);self.rpc_pending=key
            request=dict(operation=operation,requestId=key,checkpoint=str(path),checkpointSha256=hashlib.sha256(path.read_bytes()).hexdigest(),writerGeneration=saved['writerGeneration'],**payload)
            with self.output_lock:print(canonical(request).decode(),flush=True)
            try:reply=self.replies.get(timeout=25)
            except queue.Empty:raise RuntimeError('PURCHASE_BROKER_ACK_TIMEOUT')
            finally:self.rpc_pending=None
            if reply is None:raise RuntimeError('PURCHASE_BROKER_CHANNEL_CLOSED')
            if not isinstance(reply,dict) or reply.get('operation')!='purchase-response' or reply.get('requestId')!=key:raise RuntimeError('PURCHASE_BROKER_ACK_SCOPE')
            if 'error' in reply:raise RuntimeError('PURCHASE_BROKER:'+reply['error'])
            return reply['result']
    def accept_rpc(self,reply):
        if reply.get('requestId')!=getattr(self,'rpc_pending',None):raise RuntimeError('PURCHASE_BROKER_ACK_SCOPE')
        self.replies.put(reply)
    def cancel(self):self.replies.put(None)

class BrokerPipe:
    def __init__(self,channel,role,pid,operation='purchase-pipe'):self.channel=channel;self.role=role;self.child=SimpleNamespace(pid=pid);self.operation=operation
    def send(self,frame):return self.channel.rpc(self.operation,role=self.role,method='send',frame=frame)
    def receive(self):return self.channel.rpc(self.operation,role=self.role,method='receive')
    def call(self,frame):return self.channel.rpc(self.operation,role=self.role,method='call',frame=frame)
    def exchange_first_send(self, frame):
        if self.role != 'D' or self.operation != 'authorized-purchase-pipe':
            raise RuntimeError('FIRST_SEND_CHANNEL_PHASE_OR_FRAME_DENIED')
        return self.channel.rpc(self.operation, role='D', method='exchange', frame=frame)
    def close(self):return None  # The parent owns and closes the physical pipe.

def open_purchase_pair(manager,channel):
    value=channel.rpc('open-purchase')
    return dict(d=BrokerPipe(channel,'D',value['actors']['PURCHASE_D']['pid']),source=BrokerPipe(channel,'SOURCE',value['actors']['PURCHASE_SOURCE']['pid']),
        fence=value['fence'],actors=value['actors'],dReady=value['dReady'],ledgerId=value['ledgerId'])

def open_authorized_purchase_pair(channel,authorization):
    value=channel.rpc('open-authorized-purchase',authorization=authorization)
    return dict(value,d=BrokerPipe(channel,'D',value['actors']['PURCHASE_D']['pid'],'authorized-purchase-pipe'),source=BrokerPipe(channel,'SOURCE',value['actors']['PURCHASE_SOURCE']['pid'],'authorized-purchase-pipe'))
