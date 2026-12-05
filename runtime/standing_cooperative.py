"""Unwired single-owner stepping and immutable original-byte I/O foundation.

NOT_INTEGRATED: no Managed.apply/start/drive is called or copied here. The
application advance callback must perform at most one bounded owner transition,
revalidate B, and journal any B command before submitting it. The byte-exchange
backend may only transport an already admitted original packet/OS event. It must
not capture Managed, RPC/claim/admit callbacks or decide business retries.

These components do not themselves prove the shared Host's two-second fairness,
four-class capacity, real SDK cleanup or provider original reconciliation.
"""
from contextlib import closing
from datetime import datetime,timezone
from functools import wraps
import json,os,re,secrets,sqlite3,time
from pathlib import Path
from threading import Lock,Thread,get_ident
from weakref import WeakKeyDictionary
from kernel_client import canonical

_MANAGED_OWNERS=WeakKeyDictionary()
_MANAGED_OWNERS_LOCK=Lock()
_IO_POOLS={}
_IO_POOLS_LOCK=Lock()
_IO_SESSION=str(os.getpid())+':'+secrets.token_hex(16)

class _IoPool:
    def __init__(self,capacity):
        self.capacity=capacity;self.lock=Lock();self.threads={}

def journal_busy(error):
    return (getattr(error,'sqlite_errorcode',0) or 0)&255 in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED)

def nonblocking_journal(method):
    @wraps(method)
    def call(*args,**kwargs):
        try:return method(*args,**kwargs)
        except sqlite3.OperationalError as error:
            if not journal_busy(error):raise
            result=dict(state='WAIT_JOURNAL_BUSY',ownerResponsibility='ORIGINAL_WORK_UNCHANGED',originalRetained=True)
            value=args[1] if len(args)>1 else None
            if method.__name__=='begin':
                packet=decode_packet(value)
                result.update(messageId=packet['messageId'],workRef=packet['workRef'],operationId=packet['operationId'])
            elif method.__name__=='advance_one':
                message=json.loads(value)['message'];result.update(messageId=message['messageId'],workRef=message['workRef'])
            elif method.__name__=='register':result.update(messageId=value['messageId'],workRef=json.loads(canonical(value['workRef'])))
            elif method.__name__ in ('poll','load_packet'):result['operationId']=value
            elif method.__name__=='load':result['messageId']=value
            return result
    return call

def instant(value):
    if not isinstance(value,str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z',value,re.ASCII):raise ValueError('ORIGINAL_IO_DEADLINE')
    result=datetime.strptime(value,'%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=timezone.utc)
    if result.year<1970:raise ValueError('ORIGINAL_IO_DEADLINE')
    return result

def decode_packet(raw):
    if type(raw) is not bytes:raise TypeError('ORIGINAL_IO_IMMUTABLE_BYTES_REQUIRED')
    value=json.loads(raw)
    if (canonical(value)!=raw or not isinstance(value,dict)
            or set(value)!={'version','messageId','workRef','operationId','kind','deadline','request'}
            or value['version']!='standing-original-io/1'
            or value['kind'] not in ('PREPARE','START','PROVIDER','PIPE_READ','OS_EVENT')
            or not all(isinstance(value[k],str) and value[k] for k in ('messageId','operationId'))
            or not isinstance(value['workRef'],dict) or not isinstance(value['request'],dict)):
        raise ValueError('ORIGINAL_IO_PACKET_SCOPE')
    instant(value['deadline']);return value

def database(path):
    db=sqlite3.connect(path,timeout=0)
    try:db.execute('PRAGMA synchronous=FULL');return db
    except BaseException:db.close();raise

def persist_original(path,operation,raw,state,reply,error):
    # Only the I/O thread waits for receipt durability. It retains the exact
    # original bytes and its capacity while busy; no owner sleeps or re-sends.
    while True:
        try:
            with closing(database(path)) as db,db:
                db.execute('UPDATE standing_original_io SET state=?,reply=?,error=? WHERE operation=? AND packet=? AND state=\'SENT\'',(state,reply,error,operation,raw))
            return
        except sqlite3.OperationalError as failure:
            if not journal_busy(failure):raise
            time.sleep(.01)

def exchange_original(path,operation,raw,exchange):
    # Deliberately no reference to the owner, Managed, phase callback or pump.
    try:
        reply=exchange(raw)
        if type(reply) is not bytes:raise TypeError('ORIGINAL_IO_REPLY_BYTES_REQUIRED')
        state,error='REPLIED',None
    except BaseException as error:
        state,reply,error='UNKNOWN',None,type(error).__name__+':'+str(error)
        # Exception target names are cleared by Python at the except boundary.
        return persist_original(path,operation,raw,state,reply,error)
    persist_original(path,operation,raw,state,reply,error)

class OriginalIoPump:
    def __init__(self,path,exchange,*,capacity=4,now=None):
        if type(capacity) is not int or not 1<=capacity<=16 or not callable(exchange):raise ValueError('ORIGINAL_IO_CONFIG')
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        self.exchange=exchange;self.capacity=capacity;self.now=now or (lambda:datetime.now(timezone.utc))
        self.closed=False;self.local_operations=set()
        with closing(database(self.path)) as db,db:
            db.execute('CREATE TABLE IF NOT EXISTS standing_original_io(operation TEXT PRIMARY KEY,packet BLOB NOT NULL,state TEXT NOT NULL,reply BLOB,error TEXT)')
            columns={r[1] for r in db.execute('PRAGMA table_info(standing_original_io)')}
            if 'io_session' not in columns:db.execute('ALTER TABLE standing_original_io ADD COLUMN io_session TEXT')
            db.execute('CREATE TABLE IF NOT EXISTS standing_io_config(key TEXT PRIMARY KEY,value INTEGER NOT NULL)')
            db.execute("INSERT OR IGNORE INTO standing_io_config VALUES('capacity',?)",(capacity,))
            if db.execute("SELECT value FROM standing_io_config WHERE key='capacity'").fetchone()[0]!=capacity:raise ValueError('ORIGINAL_IO_CAPACITY_CONFLICT')
        key=str(self.path.resolve()).casefold()
        with _IO_POOLS_LOCK:
            pool=_IO_POOLS.setdefault(key,_IoPool(capacity))
            if pool.capacity!=capacity:raise ValueError('ORIGINAL_IO_CAPACITY_CONFLICT')
        self.lock=pool.lock;self.threads=pool.threads
    def occupied(self,db):
        occupied={op for op,state,session in db.execute("SELECT operation,state,io_session FROM standing_original_io WHERE state IN ('SENT','UNKNOWN')")
            if session!=_IO_SESSION or op not in self.threads or self.threads[op].ident is None or self.threads[op].is_alive()}
        occupied.update(op for op,thread in self.threads.items() if thread.is_alive())
        return occupied
    @nonblocking_journal
    def can_admit(self):
        with self.lock,closing(database(self.path)) as db:
            return not self.closed and len(self.occupied(db))<self.capacity
    @staticmethod
    def stage(db,raw):
        packet=decode_packet(raw);operation=packet['operationId']
        db.execute("INSERT OR IGNORE INTO standing_original_io(operation,packet,state,reply,error) VALUES(?,?,'INTENT',NULL,NULL)",(operation,raw))
        row=db.execute('SELECT packet FROM standing_original_io WHERE operation=?',(operation,)).fetchone()
        if row[0]!=raw:raise RuntimeError('ORIGINAL_IO_CONFLICT')
        return packet
    @nonblocking_journal
    def load_packet(self,operation):
        with closing(database(self.path)) as db:
            row=db.execute('SELECT packet FROM standing_original_io WHERE operation=?',(operation,)).fetchone()
        return None if row is None else bytes(row[0])
    @nonblocking_journal
    def begin(self,raw):
        decode_packet(raw)
        with self.lock:
            if self.closed:raise RuntimeError('ORIGINAL_IO_CLOSED')
            with closing(database(self.path)) as db,db:
                db.execute('BEGIN IMMEDIATE');packet=self.stage(db,raw);operation=packet['operationId']
                state=db.execute('SELECT state FROM standing_original_io WHERE operation=?',(operation,)).fetchone()[0]
                if state=='INTENT':
                    if instant(packet['deadline'])<=self.now():return dict(state='EXPIRED_NOT_SENT',operationId=operation)
                    occupied=self.occupied(db)
                    if len(occupied)>=self.capacity:return dict(state='WAIT_CAPACITY',operationId=operation)
                    db.execute("UPDATE standing_original_io SET state='SENT',io_session=? WHERE operation=? AND state='INTENT'",(_IO_SESSION,operation))
                else:return self.poll(operation)
            # SENT is durable before the only transmission opportunity. A crash
            # here is UNKNOWN, never permission to resend after reconstruction.
            thread=Thread(target=exchange_original,args=(self.path,operation,raw,self.exchange),name='standing-original-io',daemon=True)
            self.threads[operation]=thread;self.local_operations.add(operation)
            try:thread.start()
            except BaseException:
                with closing(database(self.path)) as db,db:db.execute("UPDATE standing_original_io SET state='UNKNOWN',error='THREAD_START_UNKNOWN' WHERE operation=?",(operation,))
                raise
            return dict(state='WAIT_IO',operationId=operation)
    @nonblocking_journal
    def poll(self,operation):
        with closing(database(self.path)) as db:
            row=db.execute('SELECT state,reply,error FROM standing_original_io WHERE operation=?',(operation,)).fetchone()
        if row is None:return dict(state='WAIT_ORIGINAL',operationId=operation)
        state,reply,error=row
        if state=='REPLIED':return dict(state='READY_IO',operationId=operation,reply=bytes(reply))
        if state=='INTENT':return dict(state='WAIT_NOT_SENT',operationId=operation)
        thread=self.threads.get(operation) if operation in self.local_operations else None
        if state=='SENT' and thread is not None and thread.is_alive():return dict(state='WAIT_IO',operationId=operation)
        return dict(state='UNKNOWN',operationId=operation,error=error)
    @nonblocking_journal
    def resolve_original(self,operation,raw,reply):
        """Adopt an explicitly read original; never reopen transmission."""
        packet=decode_packet(raw)
        if packet['operationId']!=operation or type(reply) is not bytes:raise RuntimeError('ORIGINAL_IO_CONFLICT')
        with self.lock:
            thread=self.threads.get(operation)
            if thread is not None and thread.is_alive():raise RuntimeError('ORIGINAL_IO_NOT_QUIESCED')
            with closing(database(self.path)) as db,db:
                db.execute('BEGIN IMMEDIATE')
                row=db.execute('SELECT packet,state,reply FROM standing_original_io WHERE operation=?',(operation,)).fetchone()
                if row is None or bytes(row[0])!=raw or row[1]=='INTENT':raise RuntimeError('ORIGINAL_IO_CONFLICT')
                if row[2] is not None and bytes(row[2])!=reply:raise RuntimeError('ORIGINAL_IO_REPLY_CONFLICT')
                db.execute("UPDATE standing_original_io SET state='REPLIED',reply=?,error=NULL WHERE operation=? AND packet=?",(reply,operation,raw))
        return dict(state='READY_IO',operationId=operation,reply=reply)
    def join(self,timeout=5):
        deadline=time.monotonic()+timeout
        for thread in list(self.threads.values()):
            if thread.ident is not None:thread.join(max(0,deadline-time.monotonic()))
        if any(t.is_alive() for t in self.threads.values()):raise RuntimeError('ORIGINAL_IO_NOT_QUIESCED')
    def close(self,timeout=5):
        with self.lock:self.closed=True
        # Caller must first stop/wait its original job and unblock its owned
        # transport. No fake cancellation, Kernel/Supervisor close or budget
        # release can be inferred from a bounded join timing out.
        self.join(timeout)

class StandingOwnerStepper:
    def __init__(self,managed,path,io,advance):
        self.managed=managed;self.path=Path(path);self.io=io;self.advance=advance
        if self.path.resolve()!=io.path.resolve() or not callable(advance):raise ValueError('STANDING_OWNER_CONFIG')
        self.owner=None;self.guard=Lock()
        with closing(database(self.path)) as db,db:
            db.execute('CREATE TABLE IF NOT EXISTS standing_owner_steps(message TEXT PRIMARY KEY,identity BLOB NOT NULL,state BLOB NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS standing_owner_calls(message TEXT PRIMARY KEY,original_state BLOB NOT NULL)')
    def bind_owner(self):
        with _MANAGED_OWNERS_LOCK,self.guard:
            claimed=_MANAGED_OWNERS.get(self.managed)
            if claimed is not None and claimed!=get_ident():raise RuntimeError('STANDING_OWNER_THREAD_REQUIRED')
            if self.owner is None:self.owner=get_ident()
            if self.owner!=get_ident():raise RuntimeError('STANDING_OWNER_THREAD_REQUIRED')
            _MANAGED_OWNERS[self.managed]=self.owner
    @nonblocking_journal
    def register(self,message,original_deadline):
        self.bind_owner();instant(original_deadline)
        identity=canonical(dict(message=message,originalDeadline=original_deadline))
        state=canonical(dict(message=message,originalDeadline=original_deadline,phase='NEW',revision=0,ioOperation=None,state='READY',details={}))
        with closing(database(self.path)) as db,db:
            db.execute('INSERT OR IGNORE INTO standing_owner_steps VALUES(?,?,?)',(message['messageId'],identity,state))
            old=db.execute('SELECT identity,state FROM standing_owner_steps WHERE message=?',(message['messageId'],)).fetchone()
            if old[0]!=identity:raise RuntimeError('STANDING_OWNER_IDENTITY_CONFLICT')
        return bytes(old[1])
    @nonblocking_journal
    def load(self,message):
        with closing(database(self.path)) as db:
            row=db.execute('SELECT state FROM standing_owner_steps WHERE message=?',(message,)).fetchone()
        return None if row is None else bytes(row[0])
    @nonblocking_journal
    def advance_one(self,original_state,ready_events=()):
        self.bind_owner()
        if type(original_state) is not bytes:raise TypeError('STANDING_OWNER_IMMUTABLE_STATE_REQUIRED')
        state=json.loads(original_state);message=state['message']['messageId']
        loaded=self.load(message)
        if isinstance(loaded,dict):return loaded
        if loaded!=original_state:raise RuntimeError('STANDING_OWNER_STATE_STALE')
        if any(not isinstance(hint,str) for hint in ready_events):raise ValueError('STANDING_READY_HINTS_ONLY')
        # Notifications carry no adopted results or authority; read our original
        # packet receipt and require the owner callback's current B recheck.
        ready=()
        if state['ioOperation'] is not None:
            observed=self.io.poll(state['ioOperation'])
            if observed['state']=='WAIT_NOT_SENT':
                packet=self.io.load_packet(state['ioOperation'])
                return packet if isinstance(packet,dict) else self.io.begin(packet)
            if observed['state']!='READY_IO':return observed
            ready=(observed,)
        # Admission of the callback itself is durable before it can touch B.
        # A crash/exception or busy post-callback commit is not permission to
        # rerun it. Only explicit original-packet reconciliation may resolve
        # that held invocation; this unwired foundation does not synthesize it.
        with closing(database(self.path)) as db,db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT state FROM standing_owner_steps WHERE message=?',(message,)).fetchone()[0]!=original_state:raise RuntimeError('STANDING_OWNER_STATE_STALE')
            pending=db.execute('SELECT original_state FROM standing_owner_calls WHERE message=?',(message,)).fetchone()
            if pending is not None:
                if pending[0]!=original_state:raise RuntimeError('STANDING_OWNER_INVOCATION_CONFLICT')
                return dict(state='WAIT_ORIGINAL',reason='OWNER_CALLBACK_DISPOSITION_UNKNOWN',messageId=message,workRef=state['message']['workRef'])
            db.execute('INSERT INTO standing_owner_calls VALUES(?,?)',(message,original_state))
        decision=self.advance(self.managed,original_state,ready)
        if (not isinstance(decision,dict) or set(decision)-{'state','nextPhase','details','ioPacket'}
                or not {'state','nextPhase','details'}<=decision.keys()
                or decision['state'] not in ('READY','READY_IO','WAIT_ORIGINAL','WAIT_QUALIFICATION','CANDIDATE')):raise ValueError('STANDING_OWNER_DECISION')
        raw=decision.get('ioPacket');operation=None
        if decision['state']=='READY_IO' and raw is None:raise ValueError('STANDING_OWNER_IO_SCOPE')
        if raw is not None:
            packet=decode_packet(raw)
            if (decision['state']!='READY_IO' or packet['messageId']!=message or packet['workRef']!=state['message']['workRef']
                    or instant(packet['deadline'])>instant(state['originalDeadline'])):raise ValueError('STANDING_OWNER_IO_SCOPE')
            operation=packet['operationId']
        updated=dict(state,phase=decision['nextPhase'],revision=state['revision']+1,ioOperation=operation,state=decision['state'],details=decision['details'])
        with closing(database(self.path)) as db,db:
            db.execute('BEGIN IMMEDIATE')
            if raw is not None:self.io.stage(db,raw)
            count=db.execute('UPDATE standing_owner_steps SET state=? WHERE message=? AND state=?',(canonical(updated),message,original_state)).rowcount
            if count!=1:raise RuntimeError('STANDING_OWNER_STATE_STALE')
            db.execute('DELETE FROM standing_owner_calls WHERE message=? AND original_state=?',(message,original_state))
        return self.io.begin(raw) if raw is not None else dict(state=decision['state'],details=decision['details'])
