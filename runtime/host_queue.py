"""Bounded private Host actor. Classification never grants Host authority.

One accepted frame is exchanged at a time. A running transaction cannot be
preempted. Transport uncertainty closes admission and never retries a frame.
"""
from collections import deque
from concurrent.futures import Future
import threading
import time

CAPACITIES={'control':64,'disposition':128,'normal':512}
WEIGHTS=('control',)*4+('disposition',)*2+('normal',)

def classify(role,method,args):
    if method in {'psp-query-submit','psp-meter-submit','psp-original','psp-close-expired-original'}:return 'disposition'
    kind=args.get('command',{}).get('payloadType') if method=='submit' else None
    if role in {'admin','qualification-assessor'} and kind=='WithdrawQualification':return 'control'
    if role in {'egress','supervisor'} and kind in {'RecordServiceObservation','RecordServiceCapacity'}:return 'disposition'
    if (role=='supervisor' and method in {'claim','recheck'}) or (role=='egress' and method=='recheck-send') or (role in {'operator','coordinator','admin','procurement','workflow'} and kind in {'SetRunMode','SetDomainMode','AdoptRevocation','AdvanceAdaptiveChange'}):return 'control'
    if (role=='resources' and method=='model-budget-finalize') or (role=='workflow' and kind in {'RegisterWait','RecordCheckpoint','AppendSignal','ConsumeWait','ExpireWait'}):return 'disposition'
    if method=='request' or (role=='broker' and method=='finish') or (role in {'operator','supervisor','broker','publisher','coordinator','reviewer','approver','acceptor','requester','procurement','egress'} and (kind in {'RecordUsage','ObserveRun','ObserveEffect','ObserveOriginalQueryEffect','ObserveIncident','HumanDecide','RecordAcceptance','RecordAdaptiveRound','BindRecovery','RebindPreparedRecovery','BindIncidentRecovery','AdmitIncidentQuery'} or (kind=='AdmitAttempt' and args.get('command',{}).get('payload',{}).get('purpose')=='QUERY'))):return 'disposition'
    return 'normal'

class HostQueue:
    LANE_LIMITS=CAPACITIES

    def __init__(self,exchange,capacities=None):
        self._exchange=exchange;self._capacity=dict(self.LANE_LIMITS if capacities is None else capacities)
        if not CAPACITIES.keys()<=self._capacity.keys()<=self.LANE_LIMITS.keys() or any(type(n) is not int or n<1 or n>self.LANE_LIMITS[k] for k,n in self._capacity.items()):raise ValueError('QUEUE_CAPACITY')
        lanes=self._capacity
        self._pending={k:deque() for k in lanes};self._condition=threading.Condition();self._closing=False;self._broken=False;self._cursor=0
        self._accepted={k:0 for k in lanes};self._rejected={k:0 for k in lanes};self._completed={k:0 for k in lanes};self._failed={k:0 for k in lanes};self._not_sent={k:0 for k in lanes};self._high={k:0 for k in lanes}
        self._thread=threading.Thread(target=self._run,name='private-host-actor',daemon=True);self._thread.start()
    def submit(self,data,lane):
        data=bytes(data)
        if len(data)>262144:raise ValueError('FRAME_LIMIT')
        if lane not in self._pending:raise ValueError('QUEUE_LANE')
        future=Future();future.set_running_or_notify_cancel();future.queued_ns=time.monotonic_ns();future.started_ns=None;future.finished_ns=None;future.host_lane=lane
        with self._condition:
            if self._closing or self._broken:raise RuntimeError('HOST_QUEUE_CLOSED')
            if len(self._pending[lane])>=self._capacity[lane]:
                self._rejected[lane]+=1;raise RuntimeError('HOST_QUEUE_FULL:'+lane)
            self._pending[lane].append((data,future));self._accepted[lane]+=1;self._high[lane]=max(self._high[lane],len(self._pending[lane]));self._condition.notify()
        return future
    def cancel_not_started(self,future):
        """Remove only this still-pending frame under the sender's claim lock."""
        with self._condition:
            if future.done() or future.started_ns is not None:return False
            lane=getattr(future,'host_lane',None)
            if lane not in self._pending:return False
            queue=self._pending[lane];remove=getattr(queue,'remove_future',None)
            if remove is not None:removed=remove(future)
            else:
                item=next((item for item in queue if item[1] is future),None)
                removed=item is not None
                if removed:queue.remove(item)
            if not removed:return False
            self._not_sent[lane]+=1;future.finished_ns=time.monotonic_ns()
            future.set_exception(RuntimeError('HOST_NOT_SENT_CANCELLED_DEADLINE'))
            self._condition.notify_all();return True
    def call(self,data,lane):return self.submit(data,lane).result()
    def metrics(self):
        with self._condition:return {name:dict(value) for name,value in [('accepted',self._accepted),('rejected',self._rejected),('completed',self._completed),('unknown',self._failed),('notSent',self._not_sent),('highWater',self._high)]}
    def _next(self):
        for _ in WEIGHTS:
            lane=WEIGHTS[self._cursor];self._cursor=(self._cursor+1)%len(WEIGHTS)
            if self._pending[lane]:return lane,self._pending[lane].popleft()
        return None
    def _run(self):
        while True:
            with self._condition:
                self._condition.wait_for(lambda:self._closing or any(self._pending.values()))
                selected=self._next()
                if selected is None:return
                lane,(data,future)=selected;future.started_ns=time.monotonic_ns()
            try:result=self._exchange(data)
            except Exception as error:
                with self._condition:
                    self._broken=True;self._failed[lane]+=1
                    for pending_lane,queue in self._pending.items():
                        while queue:
                            _,waiting=queue.popleft();self._not_sent[pending_lane]+=1;waiting.finished_ns=time.monotonic_ns();waiting.set_exception(RuntimeError('HOST_NOT_SENT_TRANSPORT_CLOSED'))
                future.finished_ns=time.monotonic_ns();future.set_exception(RuntimeError('HOST_TRANSPORT_UNKNOWN:'+type(error).__name__))
                return
            future.finished_ns=time.monotonic_ns();future.set_result(result)
            with self._condition:self._completed[lane]+=1
    def close(self,timeout=10):
        with self._condition:self._closing=True;self._condition.notify_all()
        self._thread.join(timeout)
        if self._thread.is_alive():raise RuntimeError('HOST_QUEUE_DRAIN_UNKNOWN')
