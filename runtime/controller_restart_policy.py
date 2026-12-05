"""Durable launch limits; these decisions confer no B execution authority."""
from contextlib import closing
from pathlib import Path
import hashlib,json,secrets,sqlite3

def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':'))
def digest(value):return hashlib.sha256(encoded(value).encode()).hexdigest()

class RestartBudget:
    def __init__(self,path,delays=(.2,1,5),*,scope=None,anchor=None):
        self.path=Path(path);self.delays=tuple(delays);self.scope=scope or {}
        if not self.delays or any(d<0 or d>60 for d in self.delays):raise ValueError('restart policy')
        with closing(sqlite3.connect(self.path)) as db,db:
            legacy=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='failures'").fetchone()
            modern=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='restart_decisions'").fetchone()
            if legacy and not modern:raise RuntimeError('RESTART_POLICY_MIGRATION_REQUIRED')
            db.execute('PRAGMA synchronous=FULL')
            db.executescript('CREATE TABLE IF NOT EXISTS failures(attempt INTEGER PRIMARY KEY,exit_code INTEGER NOT NULL);'
                'CREATE TABLE IF NOT EXISTS policy(id INTEGER PRIMARY KEY,body TEXT NOT NULL);'
                'CREATE TABLE IF NOT EXISTS restart_scope(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL);'
                'CREATE TABLE IF NOT EXISTS restart_decisions(sequence INTEGER PRIMARY KEY,event_key TEXT UNIQUE NOT NULL,body TEXT NOT NULL);')
            for table in ('failures','policy','restart_scope','restart_decisions'):
                for op in ('UPDATE','DELETE'):db.execute(f"CREATE TRIGGER IF NOT EXISTS {table}_no_{op} BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'immutable restart policy'); END")
            db.execute('INSERT OR IGNORE INTO policy VALUES(1,?)',(json.dumps(self.delays),))
            if db.execute('SELECT body FROM policy WHERE id=1').fetchone()[0]!=json.dumps(self.delays):raise RuntimeError('CONTROLLER_RESTART_POLICY_CHANGED')
            db.execute('INSERT OR IGNORE INTO restart_scope VALUES(1,?)',(encoded(self.scope),))
            if db.execute('SELECT body FROM restart_scope WHERE id=1').fetchone()[0]!=encoded(self.scope):raise RuntimeError('RESTART_POLICY_SCOPE_CHANGED')
        self.assert_anchor(anchor)
    def read(self,db):
        genesis=digest(dict(scope=self.scope,delays=self.delays));head=genesis;entries=[];allowed=[];heads=[genesis]
        for sequence,event_key,raw in db.execute('SELECT sequence,event_key,body FROM restart_decisions ORDER BY sequence'):
            row=json.loads(raw);unsigned={k:v for k,v in row.items() if k!='sha256'}
            if sequence!=len(entries)+1 or row['sequence']!=sequence or row['previousSha256']!=head or row['eventKey']!=event_key or digest(unsigned)!=row['sha256']:raise RuntimeError('RESTART_POLICY_HISTORY_CHANGED')
            head=row['sha256'];heads.append(head);entries.append(row)
            if row['decision']=='ALLOW':allowed.append((len(allowed)+1,row['exitCode']))
        if allowed!=db.execute('SELECT attempt,exit_code FROM failures ORDER BY attempt').fetchall():raise RuntimeError('RESTART_POLICY_HISTORY_CHANGED')
        return dict(sequence=len(entries),headSha256=head,scopeDigest=digest(self.scope),allowedRestarts=len(allowed),deniedRequests=sum(x['decision']=='DENY' for x in entries),maxRestarts=len(self.delays),stopped=any(x['decision']=='DENY' for x in entries)),heads
    def snapshot(self):
        with closing(sqlite3.connect(self.path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN');return self.read(db)[0]
    def assert_anchor(self,anchor):
        if anchor is None:return
        with closing(sqlite3.connect(self.path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            current,heads=self.read(db);number=anchor.get('sequence')
            if (anchor.get('scopeDigest')!=current['scopeDigest'] or type(number) is not int or number<0 or number>=len(heads)
                or heads[number]!=anchor.get('headSha256')):raise RuntimeError('RESTART_POLICY_ANCHOR_CHANGED')
    def failure(self,exit_code,event=None):
        if exit_code==0:return None
        event=event or dict(legacyCallNonce=secrets.token_hex(16));key=digest(event)
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE');state,_=self.read(db)
            found=db.execute('SELECT body FROM restart_decisions WHERE event_key=?',(key,)).fetchone()
            if found:
                row=json.loads(found[0])
                if row['exitCode']!=exit_code or row['event']!=event:raise RuntimeError('ORIGINAL_EXIT_CHANGED')
            else:
                allowed=not state['stopped'] and state['allowedRestarts']<len(self.delays)
                delay=self.delays[state['allowedRestarts']] if allowed else None
                row=dict(sequence=state['sequence']+1,previousSha256=state['headSha256'],eventKey=key,event=event,exitCode=exit_code,decision='ALLOW' if allowed else 'DENY',delaySeconds=delay)
                row['sha256']=digest(row)
                if allowed:db.execute('INSERT INTO failures VALUES(?,?)',(state['allowedRestarts']+1,exit_code))
                db.execute('INSERT INTO restart_decisions VALUES(?,?,?)',(row['sequence'],key,encoded(row)))
        if row['decision']=='DENY':raise RuntimeError('RESTART_BUDGET_EXHAUSTED')
        return row['delaySeconds']
