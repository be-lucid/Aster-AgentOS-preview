"""Adopt a current Prompt for an existing original Binding; never launch it.

Unknown commands are held until B returns their original terminal receipt.
No replacement Work, budget, Binding, deadline, approval or publication is made.
"""
from contextlib import closing
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import sqlite3

from kernel_client import canonical, extension_wire
from background_service import BackgroundService


class PromptAssetWaitConfig:
    def __init__(self, mandate_ref, *, page_size=16, poll_interval=0.25):
        self.mandate = mandate_ref
        self.options = dict(page_size=page_size, poll_interval=poll_interval)

    def validate(self, permissions, principals):
        needed = {'standing.read','standing.dispatch','asset.release.read','asset.release.bind'}
        if not needed <= set(permissions.get('operator', ())):
            raise ValueError('PROMPT_WAIT_OWNER_PERMISSIONS_REQUIRED')
        if 'context.build' not in permissions.get('artifact', ()):
            raise ValueError('PROMPT_WAIT_CONTEXT_READER_REQUIRED')

    def create(self, kernel):
        scope = json.loads(kernel.config.read_text(encoding='utf-8'))
        if (scope['tenant'],scope['domain']) != (self.mandate['tenantId'],self.mandate['authorityDomain']):
            raise ValueError('PROMPT_WAIT_KERNEL_SCOPE_MISMATCH')
        name = sha256(canonical(self.mandate)).hexdigest()
        return PromptAssetWaitService(kernel.database,kernel.rpc,self.mandate,
            kernel.root/'services'/('prompt-wait-'+name+'.db'),**self.options)


class CommandJournal:
    def __init__(self, path, scope):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS metadata(scope TEXT NOT NULL)')
            saved = db.execute('SELECT scope FROM metadata').fetchall()
            expected = canonical(scope).decode('utf-8')
            if saved and saved != [(expected,)]: raise ValueError('PROMPT_WAIT_JOURNAL_SCOPE_MISMATCH')
            if not saved: db.execute('INSERT INTO metadata VALUES(?)',(expected,))
            db.execute('CREATE TABLE IF NOT EXISTS intents(request_id TEXT PRIMARY KEY,work TEXT NOT NULL,'
                       'command BLOB NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL,receipt BLOB)')
            db.execute('CREATE UNIQUE INDEX IF NOT EXISTS one_pending ON intents(work) WHERE receipt IS NULL')

    def connect(self):
        return closing(sqlite3.connect(self.path, timeout=1))

    def get(self, *, work=None, request=None, committed=False):
        with self.connect() as db:
            if committed:
                row = db.execute("SELECT command,digest,state,receipt FROM intents WHERE work=? AND state='COMMITTED' LIMIT 1",(work,)).fetchone()
            elif work is not None:
                row = db.execute('SELECT command,digest,state,receipt FROM intents WHERE work=? AND receipt IS NULL',(work,)).fetchone()
            else:
                row = db.execute('SELECT command,digest,state,receipt FROM intents WHERE request_id=?',(request,)).fetchone()
        if row is None: return None
        body, digest, state, receipt = row
        if sha256(body).hexdigest() != digest: raise RuntimeError('PROMPT_WAIT_ORIGINAL_COMMAND_CHANGED')
        return dict(command=json.loads(body),state=state,receipt=json.loads(receipt) if receipt else None)

    def prepare(self, command):
        body = canonical(command)
        with self.connect() as db, db:
            db.execute('INSERT OR IGNORE INTO intents VALUES(?,?,?,?,?,NULL)',
                (command['requestId'],command['targetRef']['objectId'],body,sha256(body).hexdigest(),'PREPARED'))
        original = self.get(request=command['requestId'])
        if original is None or original['command'] != command: raise RuntimeError('PROMPT_WAIT_ORIGINAL_COMMAND_CHANGED')
        return original

    def unknown(self, request):
        with self.connect() as db, db:
            return db.execute("UPDATE intents SET state='UNKNOWN' WHERE request_id=? AND receipt IS NULL AND state='PREPARED'",(request,)).rowcount==1

    def settle(self, request, receipt):
        if receipt.get('requestId') != request: raise RuntimeError('PROMPT_WAIT_ORIGINAL_RECEIPT_MISMATCH')
        if receipt['status'] not in ('COMMITTED','REJECTED'): return False
        with self.connect() as db, db:
            db.execute('UPDATE intents SET state=?,receipt=? WHERE request_id=? AND receipt IS NULL',
                       (receipt['status'],canonical(receipt),request))
        return True


class PromptAssetWaitService(BackgroundService):
    """Use the common private Services lifecycle and single-instance tick lock."""
    def __init__(self, database, rpc, mandate_ref, journal, *, page_size=16, poll_interval=0.25):
        if Path(database).resolve() == Path(journal).resolve(): raise ValueError('PROMPT_WAIT_JOURNAL_IS_B')
        if not 1 <= page_size <= 16: raise ValueError('INVALID_PROMPT_WAIT_PAGE_SIZE')
        super().__init__('prompt-asset-wait',poll_interval)
        self.database = Path(database).resolve()
        self.rpc = rpc
        self.tenant,self.domain = mandate_ref['tenantId'],mandate_ref['authorityDomain']
        self.page_size = page_size
        self.mandate = mandate_ref
        self.after_sequence = '0'
        self.journal = CommandJournal(journal,mandate_ref)

    def retained(self, original):
        command = original['command']; request = command['requestId']
        if original['receipt'] is not None:
            return dict(state=original['state'],receipt=original['receipt'])
        claimed=False
        if original['state'] == 'PREPARED':
            if self.rpc('operator','domain')['mode'] != 'SERVING':
                return dict(state='WAIT_PREPARED_ORIGINAL_COMMAND',requestId=request)
            # Persist UNKNOWN before handing the original command to transport.
            # A crash before the actual RPC also stays owned; it is not resent.
            claimed=self.journal.unknown(request)
        if claimed:
            receipt = self.rpc('operator','submit',dict(command=command))
        else:
            record = self.rpc('operator','request',dict(request=request))
            receipt = record['result'] if record is not None else None
        if receipt is not None and self.journal.settle(request,receipt):
            return dict(state=receipt['status'],receipt=receipt)
        return dict(state='WAIT_UNKNOWN_ORIGINAL_COMMAND',requestId=request)

    def current_assets(self, wait):
        head = self.rpc('operator','asset-release-head')
        if (head['releaseRef'] != wait['releaseRef'] or head['state'] != 'ACTIVE'
                or int(head['usedWorkCount']) >= int(head['maxWorks'])
                or int(head['modelCallCount']) >= int(head['maxWorks'])): return None
        with closing(sqlite3.connect(self.database.as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
            row = db.execute('SELECT revision,state,version_id,body FROM prompt_release_heads '
                'WHERE tenant_id=? AND domain_id=? AND release_id=?',
                (self.tenant,self.domain,wait['releaseRef']['objectId'])).fetchone()
        if row is None or (str(row[0]),row[1],row[2]) != (
                head['releaseRevision'],head['state'],head['versionRef']['objectId']): return None
        slots = [dict(kind='PROMPT',interfaceVersion='risk-report-prompt/1',versionRef=head['versionRef'],
                      contentDigest=json.loads(row[3])['contentDigest']),'NONE']
        return head,sha256(canonical(slots)).hexdigest()

    def advance(self, message):
        body=message['body']; work=body['workRef']; name=work['objectId']
        if body['mandateRef'] != self.mandate or work != dict(self.mandate,objectId=name):
            raise RuntimeError('PROMPT_WAIT_DISPATCH_SCOPE_MISMATCH')
        pending=self.journal.get(work=name)
        if pending is not None: return self.retained(pending)
        committed=self.journal.get(work=name,committed=True)
        if committed is not None: return self.retained(committed)
        wait=self.rpc('operator','standing-asset-wait',dict(work=name))
        if wait['workRef'] != work: raise RuntimeError('PROMPT_WAIT_ORIGINAL_WORK_MISMATCH')
        if wait['state'] != 'WAITING': return dict(state=wait['state'],wait=wait)
        if wait['requiredSlots'] != ['PROMPT']: return dict(state='WAIT_UNSUPPORTED_ASSET_SLOTS')
        request='x20-'+sha256(canonical([message['messageId'],'bind'])).hexdigest()
        bound=self.rpc('operator','request',dict(request=request))
        if bound is None: return dict(state='WAIT_ORIGINAL_BINDING')
        if bound['result']['status'] != 'COMMITTED': return dict(state='WAIT_ORIGINAL_BINDING_REJECTED')
        assets=self.current_assets(wait)
        if assets is None: return dict(state='WAIT_CURRENT_ELIGIBLE_ASSET')
        head,digest=assets
        domain=self.rpc('operator','domain')
        if domain['mode'] != 'SERVING': return dict(state='WAIT_SERVING')
        scope=self.rpc('artifact','context-scope',dict(work=name))
        deadline=min((scope['deadline'],wait['deadline']),key=datetime.fromisoformat)
        versions=dict(domain=dict(ref=dict(work,objectId=self.domain),revision=domain['revision']),
                      work=dict(ref=work,revision='0'))
        payload=dict(waitRef=wait['waitRef'],bindingRef=bound['result']['result']['bindingRef'],expectedAssetSetDigest=digest)
        key=sha256(canonical([message['messageId'],head,versions,payload,deadline])).hexdigest()
        command=extension_wire('standing-asset-'+key,'BindWorkAsset','v40-asset-1',work,payload,versions,deadline)
        return self.retained(self.journal.prepare(command))

    def tick(self):
        if not self.tick_lock.acquire(blocking=False): return []
        try:
            if self.rpc('operator','domain')['mode'] not in ('SERVING','RECOVERY_ONLY'): return []
            page=self.rpc('operator','standing-dispatches',dict(mandateRef=self.mandate,
                afterSequence=self.after_sequence,limit=str(self.page_size)))
            results=[]
            for message in page['messages']:
                if self.stop.is_set(): break
                try: result=self.advance(message)
                except (OSError,RuntimeError) as error:
                    pending=self.journal.get(work=message['body']['workRef']['objectId'])
                    result=dict(state='WAIT_UNKNOWN_ORIGINAL_COMMAND' if pending else 'WAIT_ERROR',error=str(error))
                results.append(dict(messageId=message['messageId'],**result))
            self.after_sequence=page['afterSequence'] if len(page['messages']) == self.page_size else '0'
            return results
        finally: self.tick_lock.release()
