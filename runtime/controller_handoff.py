"""Accepted R5 data mailbox; publication does not authorize P execution."""
from contextlib import closing
from pathlib import Path
import json,sqlite3
from kernel_client import canonical

class AcceptedHandoff:
    def __init__(self,path,authority):
        self.path,self.authority=Path(path),Path(authority)
        with closing(sqlite3.connect(self.path)) as db,db:
            db.executescript('CREATE TABLE IF NOT EXISTS handoffs(producer TEXT,consumer TEXT,body BLOB NOT NULL,PRIMARY KEY(producer,consumer));'
                'CREATE TABLE IF NOT EXISTS adoptions(producer TEXT,consumer TEXT,body BLOB NOT NULL,PRIMARY KEY(producer,consumer));')
    def validate(self,producer,accepted):
        with closing(sqlite3.connect(self.authority.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute('SELECT body FROM risk_s1_work WHERE work_id=?',(producer,)).fetchone()
        state={} if row is None else json.loads(row[0]);question=state.get('question') or {}
        if (accepted.get('decision')!='Accept' or question.get('decision')!='Accept'
                or question.get('id')!=accepted.get('acceptanceRef',{}).get('objectId')
                or question.get('digest')!=accepted.get('reportDigest') or state.get('report_digest')!=accepted.get('reportDigest')
                or state.get('report')!=accepted.get('outcome',{}).get('report')
                or accepted.get('outcome',{}).get('reportDigest')!=accepted.get('reportDigest')):
            raise RuntimeError('HANDOFF_ACCEPTED_ORIGINAL_REQUIRED')
    def publish(self,producer,consumer,accepted):
        self.validate(producer,accepted);report=accepted['outcome']['report']
        body=dict(version='r5-p1-handoff/1',producer=producer,consumer=consumer,accepted=accepted,
            reportDigest=accepted['reportDigest'],projection={k:report[k] for k in ('inventoryEvent','inventoryVersion','shortfall')})
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('INSERT OR IGNORE INTO handoffs VALUES(?,?,?)',(producer,consumer,canonical(body)))
            if json.loads(db.execute('SELECT body FROM handoffs WHERE producer=? AND consumer=?',(producer,consumer)).fetchone()[0])!=body:
                raise RuntimeError('HANDOFF_IDENTITY_CONFLICT')
        return body
    def read(self,producer,consumer):
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute('SELECT body FROM handoffs WHERE producer=? AND consumer=?',(producer,consumer)).fetchone()
        if row is None:raise RuntimeError('HANDOFF_NOT_AVAILABLE')
        body=json.loads(row[0]);self.validate(producer,body['accepted']);return body
    def adopted(self,producer,consumer,handoff='r5-p1'):
        body=self.read(producer,consumer)
        with closing(sqlite3.connect(self.authority.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute('SELECT upstream,handoff,body FROM purchase_s2_work WHERE work=?',(consumer,)).fetchone()
        adopted={} if row is None else json.loads(row[2])
        if (row is None or row[:2]!=(producer,handoff) or adopted['report']!=body['reportDigest'] or adopted['projection']!=body['projection']):
            raise RuntimeError('HANDOFF_B_ADOPTION_REQUIRED')
        receipt=dict(producer=producer,consumer=consumer,handoff=handoff,reportDigest=body['reportDigest'],projection=body['projection'])
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('INSERT OR IGNORE INTO adoptions VALUES(?,?,?)',(producer,consumer,canonical(receipt)))
            if json.loads(db.execute('SELECT body FROM adoptions WHERE producer=? AND consumer=?',(producer,consumer)).fetchone()[0])!=receipt:
                raise RuntimeError('HANDOFF_ADOPTION_CONFLICT')
        return receipt
