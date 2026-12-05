"""Adopt live parent's frozen proof via original B command transactions."""
from kernel_client import ref,extension_wire
from contextlib import closing
from pathlib import Path
import json,sqlite3

def current_ticket(database,ticket):
    with closing(sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        row=db.execute("SELECT body FROM first_send_tickets WHERE tenant_id='t' AND domain_id='d' AND ticket_id=? AND root_attempt_id='p-execute'",(ticket,)).fetchone()
        if row is None:raise RuntimeError('FIRST_SEND_ORIGINAL_B_TICKET_REQUIRED')
        revised=db.execute("SELECT body FROM first_send_ticket_requalifications WHERE tenant_id='t' AND domain_id='d' AND ticket_id=? ORDER BY revision DESC LIMIT 1",(ticket,)).fetchone()
        return json.loads((revised or row)[0])

OWNER='logical:purchase-owner'
class PurchaseFirstSendRecovery:
    def __init__(self,service):self.service=service
    def submit(self,stage,payload,basis):
        s=self.service;name='purchase-first-send-'+stage;key='command:'+OWNER+':'+name
        if s.commands.known(key):receipt=s.commands.replay(key)
        else:
            command=extension_wire(name,'FirstSend','v40-first-send-1',ref('p'),payload,basis['expectedVersions'],s.deadline)
            receipt=s.commands.rpc(OWNER,'submit',dict(command=command))
        if receipt['status']!='COMMITTED':raise RuntimeError('FIRST_SEND_ORIGINAL_COMMAND_REJECTED:'+str(receipt))
        return receipt['result']
    def prepare(self):
        s=self.service;j=s.journal;profile=s.profile['firstSendContinuation']
        if j.get('first-send-ticket') is not None:return self.requalify()
        parent=getattr(s.manager,'first_send_parent',None)
        if parent is None:raise RuntimeError('FIRST_SEND_PARENT_AUTHORITY_REQUIRED')
        evidence=j.get('first-send-owner-evidence')
        if evidence is None:evidence=j.put('first-send-owner-evidence',parent('first-send-evidence'))
        if j.get('first-send-owner-registered') is None:
            basis=None if s.commands.known('command:'+OWNER+':purchase-first-send-register') else s.manager.kernel.rpc(OWNER,'first-send-basis',dict(operation='RegisterOwner',attempt='p-execute'))
            result=self.submit('register',dict(operation='RegisterOwner',attemptRef=ref('p-execute'),ownerCheckpoint=evidence['registration']),basis)
            j.put('first-send-owner-registered',result)
        packet=j.get('first-send-prepare-original')
        if packet is None:
            basis=s.manager.kernel.rpc(OWNER,'first-send-basis',dict(operation='Prepare',attempt='p-execute',ticket=profile['ticketId'],journal=evidence['frozen']['journal']))
            proof=parent('first-send-sign',scope=basis['scope'])
            packet=j.put('first-send-prepare-original',dict(basis=basis,payload=dict(operation='Prepare',attemptRef=ref('p-execute'),ticketId=profile['ticketId'],ownerProof=proof,basisDigest=basis['basisDigest'])))
        result=self.submit('prepare',packet['payload'],packet['basis']);j.put('first-send-ticket',result)
        s.checkpoint('first-send-ticket');return self.requalify()
    def requalify(self):
        s=self.service;ticket=s.profile['firstSendContinuation']['ticketId'];body=current_ticket(s.manager.kernel.database,ticket)
        generation=s.manager.kernel.rpc(OWNER,'domain')['writerGeneration']
        if body['scope']['writerGeneration']==str(generation):return body
        authorized=body['scope']['authorizationHeadRevision']!='0' or s.commands.known('command:'+OWNER+':purchase-first-send-authorize')
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='runtime_run_heads'").fetchone()
            row=None if not exists else db.execute("SELECT body FROM runtime_run_heads WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(body['scope']['targetRunId']+':0',)).fetchone()
        started=row is not None and int(json.loads(row[0]).get('processIdentity',{}).get('pid','0'))>0
        if authorized or started:
            if authorized:
                original=self.authorize(None)
                s.journal.put('first-send-authorize-recovered',original)
            from purchase_first_send_target import PurchaseFirstSendTarget
            old=PurchaseFirstSendTarget(s,scope=body['scope'])
            try:
                if not old.retire_lost_sdk():raise RuntimeError('FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED')
            finally:old.close()
            s.first_target=None
        evidence=s.manager.first_send_parent('first-send-evidence')
        stage='requalify-'+str(generation);key='command:'+OWNER+':purchase-first-send-'+stage
        if s.commands.known(key):return self.submit(stage,None,None)
        basis=s.manager.kernel.rpc(OWNER,'first-send-basis',dict(operation='Requalify',attempt='p-execute',ticket=ticket,journal=evidence['frozen']['journal']))
        proof=s.manager.first_send_parent('first-send-sign',scope=basis['scope'])
        result=self.submit(stage,dict(operation='Requalify',attemptRef=ref('p-execute'),ticketId=ticket,previousTicketDigest=basis['previousTicketDigest'],ownerProof=proof,basisDigest=basis['basisDigest']),basis)
        s.journal.put('first-send-ticket-'+stage,result);s.checkpoint('first-send-ticket-'+stage);return result
    def authorize(self,binding):
        s=self.service;name='authorize'
        if binding is not None and binding!=s.profile['firstSendContinuation']['targetRunId']+':0':
            name+='-g'+s.manager.kernel.rpc(OWNER,'domain')['writerGeneration']
        key='command:'+OWNER+':purchase-first-send-'+name
        if s.commands.known(key):return self.submit(name,None,None)
        ticket=s.profile['firstSendContinuation']['ticketId']
        basis=s.manager.kernel.rpc(OWNER,'first-send-basis',dict(operation='Authorize',attempt='p-execute',ticket=ticket,binding=binding))
        return self.submit(name,dict(operation='Authorize',attemptRef=ref('p-execute'),ticketRef=ref(ticket),targetBindingRef=ref(binding),basisDigest=basis['basisDigest']),basis)
