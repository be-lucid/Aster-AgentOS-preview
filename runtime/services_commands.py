"""Private Services command originals; B remains the authority for every result.

Persist before transport. A lost response is reconciled through the original B
request only. A missing original after an attempted send stays owned/unknown.
"""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from threading import RLock
from agentos_contracts import canonical


class ServicesCommands:
    def __init__(self,path,rpc):
        self.path=Path(path);self.transport=rpc;self.lock=RLock()
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with closing(self.connect()) as db,db:
            db.execute('CREATE TABLE IF NOT EXISTS service_commands(role TEXT,request TEXT,packet BLOB NOT NULL,state TEXT NOT NULL,receipt BLOB,PRIMARY KEY(role,request))')

    def connect(self):
        db=sqlite3.connect(self.path,timeout=0)
        db.execute('PRAGMA synchronous=FULL')
        return db

    def original(self,role,request):
        with closing(self.connect()) as db:
            row=db.execute('SELECT packet FROM service_commands WHERE role=? AND request=?',(role,request)).fetchone()
        return None if row is None else json.loads(row[0])

    def rpc(self,role,method,args=None,witnesses=None,**options):
        if method!='submit':
            if witnesses is None and not options:
                return self.transport(role,method,args)
            return self.transport(role,method,args,witnesses,**options)
        packet=dict(args=args,witnesses=witnesses)
        raw=canonical(packet);command=args['command'];request=command['requestId']
        with self.lock:
            with closing(self.connect()) as db,db:
                db.execute('BEGIN IMMEDIATE')
                db.execute("INSERT OR IGNORE INTO service_commands VALUES(?,?,?,'PREPARED',NULL)",(role,request,raw))
                previous,state,receipt=db.execute('SELECT packet,state,receipt FROM service_commands WHERE role=? AND request=?',(role,request)).fetchone()
                if previous!=raw:raise RuntimeError('SERVICES_ORIGINAL_COMMAND_CONFLICT:'+request)
                if receipt is not None:return json.loads(receipt)
                if state=='PREPARED':
                    db.execute("UPDATE service_commands SET state='UNKNOWN' WHERE role=? AND request=?",(role,request))
            if state=='PREPARED':
                receipt=self.transport(role,'submit',args,witnesses,**options)
            else:
                original=self.transport(role,'request',dict(request=request))
                if original is None:raise RuntimeError('SERVICES_ORIGINAL_COMMAND_UNKNOWN:'+request)
                if original.get('command')!=command:
                    raise RuntimeError('SERVICES_ORIGINAL_COMMAND_CONFLICT:'+request)
                receipt=original.get('result')
            if (not isinstance(receipt,dict) or receipt.get('requestId')!=request
                    or receipt.get('status') not in ('COMMITTED','REJECTED')):
                raise RuntimeError('SERVICES_ORIGINAL_COMMAND_UNKNOWN:'+request)
            with closing(self.connect()) as db,db:
                db.execute('UPDATE service_commands SET state=?,receipt=? WHERE role=? AND request=? AND packet=?',
                           (receipt['status'],canonical(receipt),role,request,raw))
            return receipt
