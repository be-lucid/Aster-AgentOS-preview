"""Private immutable content store. B owns authority; this store witnesses bytes only."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import uuid

def content_digest(data):
    return {'kind':'ARTIFACT_CONTENT','schemaVersion':'1','algorithm':'SHA-256','hex':hashlib.sha256(b'agentos/1:ARTIFACT_CONTENT:1\0'+len(data).to_bytes(8,'big')+data).hexdigest()}

class Artifacts:
    def __init__(self,root,tenant,domain,threaded=False):
        self.root=Path(root).resolve();self.root.mkdir(parents=True,exist_ok=True)
        self.tenant=tenant;self.domain=domain
        self.db=sqlite3.connect(self.root/'content.db',check_same_thread=not threaded)
        try:
            self.db.execute('PRAGMA journal_mode=WAL');self.db.execute('PRAGMA synchronous=FULL')
            self.db.execute('CREATE TABLE IF NOT EXISTS content(id TEXT PRIMARY KEY, descriptor TEXT NOT NULL, work TEXT NOT NULL,purpose TEXT NOT NULL)')
        except BaseException as start_error:
            try:self.close()
            except BaseException as cleanup_error:
                start_error.artifact_store=self
                start_error.add_note('Original artifact store cleanup incomplete: '+str(cleanup_error))
                raise start_error from cleanup_error
            raise
    def ref(self,name):return {'tenantId':self.tenant,'authorityDomain':self.domain,'objectId':name}
    def publish(self,name,data,work,purpose,media='text/plain'):
        if not isinstance(data,bytes) or len(data)>1024*1024:raise ValueError('ARTIFACT_LIMIT')
        digest=content_digest(data)
        descriptor={'ref':self.ref(name),'digest':digest,'sizeBytes':str(len(data)),'mediaType':media,'storageVersion':'v1'}
        old=self.db.execute('SELECT descriptor,work,purpose FROM content WHERE id=?',(name,)).fetchone()
        if old and old!=(json.dumps(descriptor,sort_keys=True),work,purpose):raise ValueError('IMMUTABLE_ARTIFACT_CONFLICT')
        path=self.root/digest['hex']
        if not path.exists():
            temp=self.root/(uuid.uuid4().hex+'.tmp')
            with temp.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
            # A concurrent publisher can only supply the same content-addressed bytes.
            os.replace(temp,path)
        if content_digest(path.read_bytes())!=digest:raise ValueError('CONTENT_CORRUPT')
        expected=(json.dumps(descriptor,sort_keys=True),work,purpose)
        try:
            self.db.execute('INSERT OR IGNORE INTO content VALUES(?,?,?,?)',(name,*expected))
            stored=self.db.execute('SELECT descriptor,work,purpose FROM content WHERE id=?',(name,)).fetchone()
            if stored!=expected:raise ValueError('IMMUTABLE_ARTIFACT_CONFLICT')
            self.db.commit()
        except BaseException:
            self.db.rollback();raise
        return descriptor
    def witness(self,name):
        row=self.db.execute('SELECT descriptor,work,purpose FROM content WHERE id=?',(name,)).fetchone()
        if not row:raise KeyError('UNKNOWN_ARTIFACT')
        descriptor=json.loads(row[0]);path=self.root/descriptor['digest']['hex']
        available=path.is_file() and path.stat().st_size<=1024*1024 and content_digest(path.read_bytes())==descriptor['digest']
        return {'artifactRef':descriptor,'workRef':self.ref(row[1]),'purpose':row[2],'available':available}
    def read(self,name):
        row=self.db.execute('SELECT descriptor FROM content WHERE id=?',(name,)).fetchone()
        if not row:raise KeyError('UNKNOWN_ARTIFACT')
        descriptor=json.loads(row[0])
        try:
            with (self.root/descriptor['digest']['hex']).open('rb') as stream:
                data=stream.read(1024*1024+1)
        except OSError as error:raise ValueError('ARTIFACT_UNAVAILABLE') from error
        if len(data)>1024*1024 or str(len(data))!=descriptor['sizeBytes'] or content_digest(data)!=descriptor['digest']:
            raise ValueError('ARTIFACT_UNAVAILABLE')
        return data
    def close(self):self.db.close()
