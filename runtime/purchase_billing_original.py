"""Read one signed original bill without invoking accounting or a Source RPC.

BILLING_CURRENT is a selector, never a bill or proof. The original installation,
Source head, immutable local lineage and current B usage must independently
agree. No database is created, mutated, repaired or opened for writing here.
"""
from contextlib import closing,contextmanager
import hashlib,json,sqlite3
from pathlib import Path
from types import SimpleNamespace
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from purchase_billing import PurchaseBilling,canonical,bill_digest,quantity
from purchase_billing_scope import validate_installation_profile,verify_query_original
from purchase_billing_service import PurchaseBillingService


def require(condition):
    if not condition:raise ValueError('SIGNED_ORIGINAL_BILL_REQUIRED')


@contextmanager
def original_db(path):
    path=Path(path).resolve();require(path.is_file())
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN');yield db


def identity(db,expected):
    rows=db.execute('SELECT singleton,body FROM identity').fetchall()
    require(len(rows)==1 and rows[0][0]==1 and json.loads(rows[0][1])==expected)


def state(db,name):
    rows=db.execute('SELECT body FROM state WHERE name=?',(name,)).fetchall()
    require(len(rows)==1);return json.loads(rows[0][0])


def source_history(service,profile,scope):
    pin=profile['sourcePackage'];raw=Path(pin['path']).read_bytes()
    require(hashlib.sha256(raw).hexdigest()==pin['sha256']);package=json.loads(raw)
    require(set(package)=={'statement','signature'})
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile['installerPublicKey'])).verify(
        bytes.fromhex(package['signature']),b'agentos-source-billing-install/1\0'+canonical(package['statement']))
    config=package['statement']
    if config['version']=='agentos-dev-source-billing-config/2':
        from original_effect_observation import scope_for_profile
        require(config.get('originalEffect')==dict(scope=scope_for_profile(profile),expectedParameters=profile['expectedParameters']))
    if config['version']=='agentos-dev-source-billing-config/3':
        from original_effect_observation import scope_for_profile
        require(config.get('originalEffect')==dict(scope=scope_for_profile(profile),expectedParameters=profile['expectedParameters'],receiptVersion='2'))
    require(config['version'] in ('agentos-dev-source-billing-config/1','agentos-dev-source-billing-config/2','agentos-dev-source-billing-config/3')
        and Path(config['database']).resolve()==(service.root/'source.db').resolve()
        and config['sourceIssuer']==profile['sourceIssuer'] and config['authorizationIssuer']==profile['authorizationIssuer']
        and config['scopes']==[profile['services'][d]['scope'] for d in ('PURCHASE','QUERY')])
    candidate=profile['candidateManifest']
    require(hashlib.sha256(Path(candidate['path']).read_bytes()).hexdigest()==candidate['sha256'])
    with original_db(service.root/'source.db') as db:
        installed=db.execute('SELECT config_digest,installer,body FROM s2_billing_installation WHERE singleton=1').fetchall()
        require(len(installed)==1 and installed[0][:2]==(pin['sha256'],profile['installerPublicKey']) and json.loads(installed[0][2])==config)
        pair=(scope['dimension'],scope['original'])
        heads=db.execute('SELECT bill_digest FROM s2_bill_heads WHERE dimension=? AND original=?',pair).fetchall()
        rows=db.execute('SELECT revision,bill_digest,body,previous_bill_digest,authorization_digest FROM s2_bill_history WHERE dimension=? AND original=? ORDER BY revision',pair).fetchall()
        require(len(heads)==1 and 1<=len(rows)<=128)
        entries=[]
        for revision,digest,body,previous,authorization in rows:
            bill=json.loads(body);require(bill['revision']==str(revision) and bill_digest(bill)==digest)
            signed=db.execute('SELECT scope_digest,envelope FROM s2_bill_envelopes WHERE bill_digest=?',(digest,)).fetchall()
            require(len(signed)==1 and signed[0][0]==bill_digest(scope))
            envelope=json.loads(signed[0][1])
            if revision>1:
                row=db.execute('SELECT authorization,response FROM s2_bill_authorizations WHERE fingerprint=?',(authorization,)).fetchall()
                require(len(row)==1 and json.loads(row[0][1])==envelope)
                approval=json.loads(row[0][0]);statement=approval['statement']
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile['authorizationIssuer'])).verify(
                    bytes.fromhex(approval['signature']),b'agentos-source-bill-correction/1\0'+canonical(statement))
                old=entries[-1]['bill']
                require(bill_digest(statement)==authorization and statement['version']=='agentos-source-bill-correction/1'
                    and statement['scope']==scope and statement['sourceIssuer']==profile['sourceIssuer']
                    and statement['bill']==bill and statement['previousBillDigest']==previous
                    and statement['previousRevision']==old['revision']
                    and statement['correctionOf']==dict(billDigest=previous,recordId=old['recordId'],revision=old['revision']))
            entries.append(dict(bill=bill,billDigest=digest,previousBillDigest=previous,
                                authorizationDigest=authorization,envelope=envelope))
        require(heads[0][0]==entries[-1]['billDigest'])
        first=db.execute('SELECT body FROM s2_bills WHERE dimension=? AND original=?',pair).fetchall()
        require(len(first)==1 and json.loads(first[0][0])==entries[0]['bill'])
        return entries


def b_chain(authority,scope,entries,lineage,verifier,issuer=None,correction_issuer=None):
    """Validate the current cumulative head and every original opaque receipt."""
    with original_db(authority) as db:
        owner=db.execute('''SELECT w.owner,a.work_id,a.dimension,a.unit FROM reservations r
            JOIN allocations a USING(tenant_id,domain_id,allocation_id)
            JOIN work_items w ON w.tenant_id=a.tenant_id AND w.domain_id=a.domain_id AND w.work_id=a.work_id
            WHERE r.tenant_id=? AND r.domain_id=? AND r.reservation_id=?''',
            (scope['tenant'],scope['domain'],scope['reservation'])).fetchone()
        require(owner==(scope['owner'],scope['work'],scope['dimension'],scope['unit']))
        meter=db.execute('SELECT body FROM usage_meter_states WHERE tenant_id=? AND domain_id=? AND reservation_id=?',
                         (scope['tenant'],scope['domain'],scope['reservation'])).fetchall()
        require(len(meter)==1);meter=json.loads(meter[0][0])
        require(meter.get('mode')=='CUMULATIVE' and meter.get('finality') is True)
        charges=db.execute('SELECT usage_id,debit,refund,before_total,after_total,body FROM usage_charge_entries WHERE tenant_id=? AND domain_id=? AND reservation_id=?',
                           (scope['tenant'],scope['domain'],scope['reservation'])).fetchall()
        require(len(charges)==len(entries))
        facts=[(principal,json.loads(body),seq) for principal,body,seq in db.execute(
            "SELECT principal,body,commit_seq FROM facts WHERE tenant_id=? AND domain_id=? AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='RecordUsage' AND json_extract(CAST(body AS TEXT),'$.command.payload.billableInvocationRef.objectId')=? AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq",
            (scope['tenant'],scope['domain'],scope['reservation']))]
        previous_ref=None;amount=debits=refunds=0;refs=[]
        for entry in entries:
            bill=entry['bill'];usage=verifier.usage(bill,previous_ref);digest=bill_digest(usage)
            matched=[row for row in charges if json.loads(row[5])==usage];require(len(matched)==1)
            row=matched[0];next_amount=quantity(bill['amount']);debit=max(0,next_amount-amount);refund=max(0,amount-next_amount)
            require(row[1:5]==(debit,refund,amount,next_amount))
            reference=verifier.ref(row[0])
            observations=db.execute('SELECT fingerprint,body FROM usage_observations WHERE tenant_id=? AND domain_id=? AND meter=? AND account=? AND stream=? AND record_id=? AND revision=?',
                (scope['tenant'],scope['domain'],scope['meter'],scope['account'],scope['original'],scope['recordId'],quantity(bill['revision']))).fetchall()
            require(len(observations)==1 and observations[0][0]==digest and json.loads(observations[0][1])==usage)
            fact=None
            for principal,candidate,seq in facts:
                if candidate['command']['payload']!=usage or candidate['result']['result'].get('usageRef')!=reference:continue
                if principal!=scope['owner']:
                    from original_financial_observation import verify_observation
                    try:verify_observation(db,scope,issuer,usage,candidate,principal,seq,correction_issuer)
                    except ValueError:continue
                fact=candidate;break
            require(fact is not None)
            expected_proof=dict(usageRef=reference,payloadDigest=digest,originalFactDigest=bill_digest(fact),result=fact['result']['result'])
            record=lineage[entry['billDigest']]
            require(record['usage']==usage and record['usageRef']==reference and all(record['proof'].get(k)==v for k,v in expected_proof.items()))
            previous_ref=reference;refs.append(reference);amount=next_amount;debits+=debit;refunds+=refund
        current=meter.get('cumulative') or {}
        require((str(current.get('revision')),str(current.get('amount')),current.get('digest'),current.get('receipt'))==
                (entries[-1]['bill']['revision'],str(amount),digest,previous_ref['objectId']))
        require(tuple(str(meter.get(k)) for k in ('recognized','debited','refunded'))==(str(amount),str(debits),str(refunds)))
        reservation=db.execute('SELECT confirmed,finality FROM reservations WHERE tenant_id=? AND domain_id=? AND reservation_id=?',
                               (scope['tenant'],scope['domain'],scope['reservation'])).fetchone()
        # Confirmed reservation exposure retains original gross debits.
        # Signed refunds reduce meter recognition, never replenish budget.
        require(reservation==(debits,1));return refs


def verified_original_bill(service,dimension,summary):
    """Return the signed current original bill, or reject without any writes."""
    try:return _verified_original_bill(service,dimension,summary)
    except (KeyError,TypeError,IndexError,ValueError,OSError,sqlite3.Error,InvalidSignature) as error:
        raise ValueError('SIGNED_ORIGINAL_BILL_REQUIRED') from error


def _verified_original_bill(service,dimension,summary):
    profile=validate_installation_profile(service.profile['billingInstallation']);selected=profile['services'][dimension];scope=selected['scope']
    authority=Path(service.manager.kernel.database).resolve();root=service.root/'accounting';specific=root/dimension.lower()
    if dimension=='QUERY':verify_query_original(profile,service.journal.get('original-query'),authority)
    require(isinstance(summary,dict) and set(summary)=={'state','owner','headBillDigest','amount','costFinal','results','effectKnowledge'}
        and summary['state']=='BILLING_CURRENT' and summary['costFinal'] is True and summary['owner']==scope['owner']
        and summary['effectKnowledge']=='NOT_INFERRED_FROM_BILL')
    with original_db(root/'identity.db') as db:identity(db,dict(profile=profile,authority=str(authority)))
    with original_db(specific/'service.db') as db:
        identity(db,dict(profile=selected,authority=str(authority)))
        pending=db.execute("SELECT body FROM state WHERE name='pending'").fetchone()
        require(pending is None or json.loads(pending[0]) is None);cached=state(db,'verified')
    entries=source_history(service,profile,scope)
    require(set(cached)=={'history','headBillDigest'} and len(cached['history'])==len(entries) and cached['headBillDigest']==entries[-1]['billDigest'])
    for remembered,entry in zip(cached['history'],entries):
        require(set(remembered) in (set(entry),set(entry)|{'authorization'}))
        require({k:v for k,v in remembered.items() if k!='authorization'}==entry)
        if 'authorization' in remembered:
            with original_db(service.root/'source.db') as source:
                original=source.execute('SELECT authorization FROM s2_bill_authorizations WHERE fingerprint=?',(entry['authorizationDigest'],)).fetchall()
                require(len(original)==1 and json.loads(original[0][0])==remembered['authorization'])
    verifier=object.__new__(PurchaseBilling);verifier.scope=scope
    verifier.key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(selected['sourceIssuer']))
    PurchaseBillingService.verify_history(SimpleNamespace(profile=selected,billing=verifier),
        dict(state='KNOWN',scope=scope,sourceIssuer=selected['sourceIssuer'],history=entries,headBillDigest=cached['headBillDigest']),entries[-1]['envelope'])
    lineage={}
    with original_db(specific/'lineage.db') as db:
        identity(db,dict(scope=scope,issuer=selected['sourceIssuer'],authority=str(authority)))
        require(db.execute('SELECT 1 FROM disputes LIMIT 1').fetchone() is None)
        require(db.execute('SELECT digest FROM head WHERE singleton=1').fetchone()==(entries[-1]['billDigest'],))
        for entry in entries:
            digest=entry['billDigest']
            row=db.execute('''SELECT b.body,b.revision,i.name,i.payload,i.attestation,a.bill_digest,a.envelope,c.usage_ref,c.proof
                FROM source_bills b JOIN intents i ON i.digest=b.digest JOIN source_attestations a ON a.digest=i.attestation
                JOIN committed c ON c.digest=b.digest WHERE b.digest=?''',(digest,)).fetchall()
            require(len(row)==1);row=row[0];usage=json.loads(row[3])
            require(json.loads(row[0])==entry['bill'] and str(row[1])==entry['bill']['revision']
                and row[2]=='bill-lineage-'+bill_digest(dict(scope=scope,usage=usage))
                and row[4]==bill_digest(entry['envelope']) and row[5]==digest and json.loads(row[6])==entry['envelope'])
            lineage[digest]=dict(usage=usage,usageRef=json.loads(row[7]),proof=json.loads(row[8]))
    refs=b_chain(authority,scope,entries,lineage,verifier,selected['sourceIssuer'],profile['authorizationIssuer'])
    results=summary['results'];require(isinstance(results,list) and len(results)==len(entries))
    for result,entry,reference in zip(results,entries,refs):
        require(set(result)=={'state','owner','billDigest','usageRef'} and result['state'] in ('RECORDED','ADOPTED_ORIGINAL','REPLAY','STALE')
            and result['owner']==scope['owner'] and result['billDigest']==entry['billDigest'] and result['usageRef']==reference)
    require(summary['headBillDigest']==entries[-1]['billDigest'] and summary['amount']==entries[-1]['bill']['amount'])
    # Source may publish a correction while B originals are being read. Do not
    # report the old signed head as current after that intervening publication.
    with original_db(service.root/'source.db') as db:
        require(db.execute('SELECT bill_digest FROM s2_bill_heads WHERE dimension=? AND original=?',
                           (dimension,scope['original'])).fetchall()==[(entries[-1]['billDigest'],)])
    return entries[-1]['bill']
