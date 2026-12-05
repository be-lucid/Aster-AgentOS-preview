"""Exact original IO on a live application-owned P pipe; never a resend grant."""
from queue import Empty
import json
from kernel_client import canonical
from purchase_service import OwnedPipe


class PendingPurchaseFrame(Exception):pass


def original_reply(supervisor,dispatch,reply):
    """An app-retained, still-live SDK may consume its original reply once."""
    process=supervisor.processes.get(dispatch)
    if not hasattr(supervisor,'purchase_original_replies'):supervisor.purchase_original_replies={}
    key=(dispatch,reply['call']);raw=canonical(reply);old=supervisor.purchase_original_replies.get(key)
    if old is not None:
        if old['process'] is not process:raise RuntimeError('P_REPLY_ORIGINAL_PROCESS_CHANGED')
        if old['packet']!=raw:raise RuntimeError('P_REPLY_ORIGINAL_PACKET_CHANGED')
        return old['state']
    if process is None or process.poll() is not None:raise RuntimeError('P_REPLY_ORIGINAL_SDK_NOT_LIVE')
    saved=dict(packet=raw,state='UNKNOWN',process=process);supervisor.purchase_original_replies[key]=saved
    supervisor.respond(dispatch,reply)
    saved['state']='SENT'
    return saved['state']


class OriginalPurchasePipe(OwnedPipe):
    def __init__(self,*args,**options):
        self.original_writes={};self.original_reads={}
        super().__init__(*args,**options)

    def send_original(self,key,frame):
        raw=canonical(frame);old=self.original_writes.get(key)
        if old is not None:
            if old['packet']!=raw:raise RuntimeError('ORIGINAL_PIPE_PACKET_CHANGED:'+key)
            return old['state']
        original=dict(packet=raw,state='UNKNOWN');self.original_writes[key]=original
        # UNKNOWN precedes the first possible byte. An error after a partial or
        # complete write can only read the original result, never write again.
        super().send(frame)
        original['state']='SENT'
        return original['state']

    def read_original(self,key):
        if key not in self.original_reads:
            try:raw=self.queue.get_nowait()
            except Empty:raise PendingPurchaseFrame()
            self.original_reads[key]=raw
        raw=self.original_reads[key]
        if not raw or len(raw)>1024*1024 or not raw.endswith(b'\n'):raise RuntimeError('PURCHASE_CHANNEL_CLOSED')
        return json.loads(raw)
