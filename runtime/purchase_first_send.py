"""Consume an already B-authorized original opportunity through explicit D IO.

This does not create a ticket/SDK/owner proof or open a frozen parent's pipes.
Only parent channels bound to the exact accepted token may be supplied.
"""
from contextlib import closing
from pathlib import Path
import hashlib,json,sqlite3
from kernel_client import canonical,ref

def sha(value):return hashlib.sha256(canonical(value)).hexdigest()
def source_request(mapping):
    p=mapping['parameters']
    return dict(requestId='p-'+mapping['businessKey'],requisition=p['requisitionId'],approvalLot=p['approvedBatchId'],operation='CREATE_ORDER',quoteRef=mapping['quoteRef'],quoteRevision=p['expectedRequisitionRevision'],supplier=p['supplierId'],sku=p['lineItems'][0]['itemId'],quantity=p['lineItems'][0]['quantity'],unitPrice=p['lineItems'][0]['unitPriceMinor'],currency='TEST')

def source_original(service,mapping,actual):
    request=source_request(mapping);request_id=request['requestId'];parameters=mapping['parameters']
    if actual.get('state')!='COMMITTED' or actual.get('amount')!=parameters['totalMinor']:raise RuntimeError('PURCHASE_ORIGINAL_NOT_CONFIRMED')
    try:
        with closing(sqlite3.connect((Path(service.root)/'source.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            stored=db.execute('SELECT fingerprint,receipt FROM requests WHERE request_id=?',(request_id,)).fetchone()
            order=db.execute('SELECT amount FROM orders WHERE request_id=?',(request_id,)).fetchone()
    except sqlite3.Error:raise RuntimeError('PURCHASE_FIRST_SEND_SOURCE_ORIGINAL_REQUIRED') from None
    if (stored is None or order is None or stored[0]!=sha(request) or json.loads(stored[1])!=actual
            or order[0]!=parameters['totalMinor'] or actual.get('quoteRevision')!=request['quoteRevision']):
        raise RuntimeError('PURCHASE_FIRST_SEND_SOURCE_ORIGINAL_REQUIRED')
    return request_id

def adopt_first_send_reply(service,authorization,channels,response):
    if response.get('state')!='COMMITTED_ORIGINAL_REPLY':return False
    mapping=service.journal.get('mapping');grant=authorization.get('grant',{});unsigned=dict(authorization);digest=unsigned.pop('authorizationDigest',None)
    if (response.get('originalReplyOnly') is not True or sha(unsigned)!=digest
        or authorization.get('kind')!='UNCONSUMED_FIRST_SEND' or grant.get('attempt_id')!='p-execute'
        or grant.get('subject_id')!='p-action' or grant.get('purpose')!='EXECUTE' or grant.get('mapped_request_digest')!=sha(mapping)
        or authorization.get('authorizationRef')!=sha(grant) or channels.get('authorizationRef')!=authorization['authorizationRef']
        or str(channels.get('fence'))!=str(grant.get('sender_fence'))
        or any(response.get(k)!=v for k,v in dict(authorizationRef=authorization['authorizationRef'],authorizationDigest=digest,mappingDigest=sha(mapping)).items())):
        raise RuntimeError('PURCHASE_FIRST_SEND_ORIGINAL_REPLY_SCOPE')
    actual=response.get('sourceReply',{});request_id=source_original(service,mapping,actual)
    observed=response.get('result',{}).get('result',{});raw=observed.get('rawResponse',{})
    if (not observed.get('observationId') or observed.get('subjectId')!='p-action' or observed.get('attemptId')!='p-execute'
        or observed.get('purpose')!='EXECUTE' or observed.get('mappedRequestDigest')!=sha(mapping)
        or raw.get('knowledge')!='CONFIRMED' or raw.get('requestId')!=request_id or raw.get('businessKey')!=mapping['businessKey']
        or raw.get('parametersDigest')!=sha(mapping['parameters']) or any(raw.get(k)!=v for k,v in actual.items())):
        raise RuntimeError('PURCHASE_FIRST_SEND_ORIGINAL_D_REPLY_REQUIRED')
    service.command('purchase-owner','first-send-observe','ObserveEffect',dict(actionRef=ref('p-action'),attemptRef=ref('p-execute'),sourceObservationRef=ref(observed['observationId'])),witnesses={'source':{observed['observationId']:observed}})
    service.journal.put('first-send-transport-provenance',dict(authorizationRef=authorization['authorizationRef'],authorizationDigest=digest,actualSenderFence=str(grant['sender_fence']),mappedRequestDigest=sha(mapping)))
    service.journal.put('effect',dict(observation=observed,requestId=request_id));return True

def original_d_refusal(service, intent):
    """A cold diagnostic, available only for the exact B token and private D exchange."""
    from purchase_owner_journal import OwnerJournal
    auth = intent.get('authorization') or {}
    scope = auth.get('scope') or {}
    owner_origin = scope.get('ownerOrigin')
    mapping = intent.get('mapping')
    if not owner_origin or auth.get('grant', {}).get('mapped_request_digest') != sha(mapping):
        return None
    path = service.root / 'pipe-owner.db'
    if not path.is_file():
        return None
    try:
        with closing(sqlite3.connect(Path(service.manager.kernel.database).resolve().as_uri()+'?mode=ro', uri=True)) as b:
            row = b.execute('SELECT body FROM first_send_authorizations WHERE tenant_id=? AND domain_id=? '
                            'AND authorization_ref=?', ('t', 'd', auth['authorizationRef'])).fetchone()
            if row is None or json.loads(row[0]) != auth:
                return None
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro', uri=True)) as db:
            db.execute('BEGIN')
            # Read the original chain without creating an owner, an anchor or any table.
            journal = OwnerJournal.__new__(OwnerJournal)
            journal.origin, journal.anchor = owner_origin, None
            entries = journal.read(db)['entries']
    except (sqlite3.Error, RuntimeError, ValueError, KeyError):
        return None
    receipt = {'error': 'SEND_GRANT_EXPIRED'}
    channel = dict(actionId=auth['grant']['subject_id'], attemptId=auth['grant']['attempt_id'],
                   channel='PURCHASE_D', method='dispatch', authorizationRef=auth['authorizationRef'])
    def exchange(frame, reply):
        def response(operation, value):
            return dict(event='PIPE_RESPONSE', role='PURCHASE_D', generation=scope['writerGeneration'],
                        operation=operation, response=value)
        return [('PIPE_FORWARD', dict(channel, frameSha256=sha(frame))),
                ('CHECKPOINT', response('send', None)),
                ('CHECKPOINT', dict(channel, frameSha256=sha(None))),
                ('CHECKPOINT', response('receive', reply))]
    first = dict(firstSendAuthorization=auth, mapping=mapping)
    alternatives = [exchange(first, receipt),
                    exchange(first, dict(event='recheck-first-send', authorization=auth)) + exchange(dict(ok=True), receipt)]
    anchor = next((i for i, entry in enumerate(entries) if entry['sha256'] == scope.get('checkpointOwnerHead')), None)
    if anchor is None:
        return None
    tail = [(e['kind'], e['body']) for e in entries[anchor+1:]]
    for expected in alternatives:
        if any(tail[i:i+len(expected)] == expected for i in range(len(tail)-len(expected)+1)):
            return dict(reason=receipt['error'], authorizationRef=auth['authorizationRef'],
                        authorizationDigest=auth['authorizationDigest'], attempt=auth['grant']['attempt_id'])
    return None


def record_d_expiry(service, authorization, response):
    if response != {'error': 'SEND_GRANT_EXPIRED'}:
        return False
    intent = service.journal.get('first-send-consumption-intent')
    if not intent or intent['authorization'] != authorization or intent['mapping'] != service.journal.get('mapping'):
        raise RuntimeError('PURCHASE_FIRST_SEND_ORIGINAL_CONFLICT')
    refusal = dict(authorizationRef=authorization['authorizationRef'],
                   authorizationDigest=authorization['authorizationDigest'],
                   attempt=authorization['grant']['attempt_id'], response=response)
    old = service.journal.get('first-send-d-refusal')
    if old is not None and old != refusal:
        raise RuntimeError('PURCHASE_FIRST_SEND_ORIGINAL_CONFLICT')
    if old is None:
        service.journal.put('first-send-d-refusal', refusal)
    service.status = dict(state='P_FIRST_SEND_D_REFUSED', reason=response['error'], original=refusal)
    return True


def consume_first_send(service,authorization,channels):
    mapping=service.journal.get('mapping');grant=authorization.get('grant',{})
    if (authorization.get('kind')!='UNCONSUMED_FIRST_SEND' or grant.get('attempt_id')!='p-execute'
            or grant.get('subject_id')!='p-action' or grant.get('purpose')!='EXECUTE'
            or grant.get('mapped_request_digest')!=sha(mapping)
            or authorization.get('authorizationRef')!=sha(grant)
            or channels.get('authorizationRef')!=authorization['authorizationRef']
            or str(channels.get('fence'))!=str(grant.get('sender_fence'))):
        raise RuntimeError('PURCHASE_FIRST_SEND_CHANNEL_AUTHORITY_REQUIRED')
    old=service.journal.get('first-send-consumption-intent')
    if old is not None:
        if old!=dict(authorization=authorization,mapping=mapping):raise RuntimeError('PURCHASE_FIRST_SEND_ORIGINAL_CONFLICT')
        refusal = service.journal.get('first-send-d-refusal')
        if refusal is not None:
            if not record_d_expiry(service, authorization, refusal['response']):
                raise RuntimeError('PURCHASE_FIRST_SEND_ORIGINAL_CONFLICT')
            return False
        # Once the original opportunity may have reached D, recovery queries
        # original spool/Source; never dispatches a second frame after restart.
        return service.recover_effect()
    d=channels['d'];source=channels['source']
    service.journal.put('first-send-consumption-intent',dict(authorization=authorization,mapping=mapping))
    if service.journal.get('send-intent') is None:service.journal.put('send-intent',dict(attempt='p-execute',mapping=mapping))
    service.checkpoint('first-send-intent')
    def exchange(frame):
        paired = getattr(d, 'exchange_first_send', None)
        if paired is not None:
            return paired(frame)
        d.send(frame)
        return d.receive()
    check=exchange(dict(firstSendAuthorization=authorization,mapping=mapping))
    if record_d_expiry(service, authorization, check):return False
    if check!=dict(event='recheck-first-send',authorization=authorization):raise RuntimeError('PURCHASE_FIRST_SEND_D_RECHECK')
    allowed=service.manager.kernel.rpc('logical:purchase-egress','recheck-first-send',dict(authorization=authorization))
    if allowed is not True:raise RuntimeError('PURCHASE_FIRST_SEND_AUTHORITY_DENIED')
    transport=exchange(dict(ok=allowed))
    if record_d_expiry(service, authorization, transport):return False
    expected=dict(event='transport-first-send',purpose='EXECUTE',mapping=mapping,actualSenderFence=str(grant['sender_fence']),authorizationRef=authorization['authorizationRef'],authorization=authorization)
    if transport!=expected:raise RuntimeError('PURCHASE_FIRST_SEND_TRANSPORT_SCOPE')
    parameters=mapping['parameters'];request_id='p-'+mapping['businessKey']
    request=source_request(mapping)
    actual=source.call(dict(method='execute',senderFence=transport['actualSenderFence'],purchase=request))
    # Fixed Source contract returns no request ID in its receipt. Correlate the
    # response with the original persistent primary key and request fingerprint;
    # matching amount alone can never justify a CONFIRMED observation.
    source_original(service,mapping,actual)
    service.checkpoint('first-send-source')
    d.send(dict(ok=dict(actual,requestId=request_id,knowledge='CONFIRMED',businessKey=mapping['businessKey'],parametersDigest=sha(parameters))))
    result=d.receive()
    if not isinstance(result,dict) or 'result' not in result:raise RuntimeError('PURCHASE_FIRST_SEND_OBSERVATION_UNKNOWN')
    observed=result['result'];service.checkpoint('first-send-spool')
    service.command('purchase-owner','first-send-observe','ObserveEffect',dict(actionRef=ref('p-action'),attemptRef=ref('p-execute'),sourceObservationRef=ref(observed['observationId'])),witnesses={'source':{observed['observationId']:observed}})
    service.journal.put('first-send-transport-provenance',dict(authorizationRef=authorization['authorizationRef'],authorizationDigest=authorization['authorizationDigest'],actualSenderFence=transport['actualSenderFence'],mappedRequestDigest=sha(mapping)))
    service.journal.put('effect',dict(observation=observed,requestId=request_id));return True
