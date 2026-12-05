"""Read an already committed original prepare projection; never submit a command."""
from contextlib import closing
from pathlib import Path
import hashlib,json,sqlite3

def require(value):
    if not value:raise RuntimeError('PROJECTED_PREPARE_ORIGINAL_REQUIRED')

def expected_projection(intent):
    from agentos_contracts import canonical
    manifest=intent['run']['manifest'];typed=dict(kind='CONTEXT_MANIFEST',schemaVersion='1')
    require(manifest['digest']==dict(typed,algorithm='SHA-256',hex=hashlib.sha256(canonical(dict(typed,value=manifest['value']))).hexdigest()))
    def ref(value):return dict(tenantId='t',authorityDomain='d',objectId=value)
    require(manifest['manifestRef']==ref(manifest['manifestRef']['objectId']))
    return dict(request=dict(binding='p-run:0',dispatch=intent['run']['prepare'],receipt='p-env',manifest=manifest['manifestRef']['objectId'],digest=manifest['digest']),
        environmentRef=ref('synthetic-env'),principalRef=ref('purchase-owner'),logicalClientRef=ref('purchase-owner'),notAfter=intent['originalDeadline'])

def read_projection(database,intent):
    with closing(sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        rows=db.execute("SELECT tenant_id,domain_id,body FROM reference_prepare_projections WHERE binding_id='p-run:0'").fetchall()
    require(len(rows)==1 and rows[0][:2]==('t','d'))
    raw=rows[0][2];body=json.loads(raw);require(body==expected_projection(intent))
    return dict(body=body,rawSha256=hashlib.sha256(raw if isinstance(raw,bytes) else raw.encode()).hexdigest())

def verify_projection(database,value):
    origin=value['origin'];done=value['completed'];before=origin['projectionBefore']
    require(origin['projectionCountBefore']==1 and before==read_projection(database,value['intent'])
        and done['projectionReused'] is True and done['projectionRpcRepeated'] is False
        and done['projectionAfterSha256']==before['rawSha256'])
