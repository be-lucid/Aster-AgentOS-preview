"""Read-only H08 eligibility for one installer-declared original UNKNOWN.

No Source read, QUERY, effect inference or new send permission occurs here.
The normal ADR008 B gate still validates the original liability and scope.
"""
from contextlib import closing
from pathlib import Path
import hashlib,json,sqlite3
from kernel_client import canonical

def sha(value):return hashlib.sha256(canonical(value)).hexdigest()

def original_unknown_ready(service):
    if service.profile.get('nativeContinuation',{}).get('allowOriginalUnknown') is not True:return False
    journal=service.journal;mapping=journal.get('mapping');intent=journal.get('send-intent');unknown=journal.get('original-unknown')
    if not mapping or intent!=dict(attempt='p-execute',mapping=mapping) or not unknown or journal.get('effect') is not None:return False
    request='p-'+mapping['businessKey'];observation=unknown.get('observation',{})
    raw=observation.get('rawResponse',{})
    if (unknown.get('requestId')!=request or observation.get('subjectId')!='p-action' or observation.get('attemptId')!='p-execute'
            or observation.get('purpose')!='EXECUTE' or observation.get('mappedRequestDigest')!=sha(mapping)
            or raw.get('knowledge')!='UNKNOWN' or raw.get('state')!='UNKNOWN' or raw.get('requestId')!=request
            or raw.get('businessKey')!=mapping['businessKey'] or raw.get('parametersDigest')!=sha(mapping['parameters'])):return False
    with closing(sqlite3.connect(Path(service.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        row=db.execute("SELECT t.action_id,t.binding_id,t.purpose,t.mapped_digest,t.mapped_body,t.send_grant,a.work_id,a.binding_id,a.effect_knowledge FROM attempts t JOIN actions a USING(tenant_id,domain_id,action_id) WHERE t.tenant_id='t' AND t.domain_id='d' AND t.attempt_id='p-execute'").fetchone()
        if row is None or row[:4]!=('p-action','p-run:0','EXECUTE',sha(mapping)) or json.loads(row[4])!=mapping or row[6:]!=('p','p-run:0','POSSIBLE'):return False
        grant=json.loads(row[5])
        if any(grant.get(k)!=v for k,v in dict(tenant='t',domain='d',attempt_id='p-execute',subject_id='p-action',purpose='EXECUTE',mapped_request_digest=sha(mapping)).items()):return False
    with closing(sqlite3.connect((service.root/'d.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        spool=db.execute("SELECT observation_id,body FROM observation_spool WHERE tenant='t' AND domain='d' AND attempt_id='p-execute'").fetchone()
        consumed=db.execute("SELECT fingerprint,state FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id='p-execute'").fetchone()
        return spool is not None and spool[0]==observation.get('observationId') and json.loads(spool[1])==observation and consumed==(sha(grant),'SEND_STARTED')
