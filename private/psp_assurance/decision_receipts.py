"""Private pre-admission artifact; the native consumer independently commits or rejects."""
from datetime import timedelta
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from conformance.wire import canonicalize
from conformance.guarantees import _timestamp
from native_host_auth import NativeHostAuth
from native_time import check_interval
from psp_assurance_intake import check_read_set,VerifiedArtifact
from signed_originals import _canonical_object

DECISION_CONTEXT=b'agentos-psp-intake-decision/1\0'


class DecisionReceiptService:
    def __init__(self,*,auth,verifier_ref,signing_key,profile,requirements,context,declaration,
                 authenticator,native_heads,authority_heads):
        if (not isinstance(auth,NativeHostAuth) or not isinstance(signing_key,Ed25519PrivateKey)
                or not isinstance(verifier_ref,str) or not verifier_ref
                or not all(callable(v) for v in (authenticator,native_heads,authority_heads))):
            raise ValueError('TRUSTED_VERIFICATION_SERVICE_CONFIGURATION_REQUIRED')
        self.auth=auth;self.verifier_ref=verifier_ref;self.key=signing_key
        import json
        self.inputs=json.loads(canonicalize([profile,requirements,context,declaration]))
        self.authenticator=authenticator;self.native_heads=native_heads;self.authority_heads=authority_heads

    @staticmethod
    def digest(value):return 'sha256:'+hashlib.sha256(canonicalize(value)).hexdigest()

    def issue(self,bearer,native_command_bytes,collection):
        import json
        caller=self.auth.authenticate(bearer)
        if self.auth.submit_method not in caller.methods:raise ValueError('NATIVE_SUBMIT_NOT_AUTHORIZED')
        command=_canonical_object(native_command_bytes);target=command.get('targetRef',{})
        profile,requirements,context,declaration=self.inputs
        scope=context['scope']
        if (not isinstance(target,dict)
                or (target.get('tenantId'),target.get('authorityDomain'))!=(caller.tenant_id,caller.authority_domain)
                or (scope['tenantId'],scope['authorityDomain'])!=(caller.tenant_id,caller.authority_domain)):
            raise ValueError('NATIVE_COMMAND_SCOPE')
        collection=json.loads(canonicalize(collection))
        native=json.loads(canonicalize(self.native_heads()));heads=json.loads(canonicalize(self.authority_heads()))
        if native!=declaration['decisionReadSet']:raise ValueError('NATIVE_HEADS_CHANGED_FROM_DECLARATION')
        verified=[]
        def authenticate(raw,expected):
            receipt=self.authenticator(raw,expected)
            if isinstance(receipt,VerifiedArtifact):verified.append(receipt)
            return receipt
        intake=check_read_set(profile,requirements,context,declaration,collection,
                              authenticator=authenticate,current_heads=heads)
        if intake['status']!='LOCAL_INTAKE_MATCHED' or intake['referenceEvaluation']['decision']!='ALLOW':
            raise ValueError('INTAKE_NOT_ALLOW')
        if not verified or any(r.authenticated_not_before is None or r.authenticated_not_after is None
                               or r.authenticated_original_digest is None or r.authenticated_key_digest is None for r in verified):
            raise ValueError('AUTHENTICATED_VALIDITY_WINDOW_REQUIRED')
        clock=declaration['clockInterval'];lower,upper=map(_timestamp,(clock['lower'],clock['upper']))
        starts=[_timestamp(profile['issuedAt'])];ends=[_timestamp(profile['expiresAt'])]
        for receipt in verified:
            starts.append(_timestamp(receipt.authenticated_not_before));ends.append(_timestamp(receipt.authenticated_not_after))
        members={m['authorityRef']:m for m in declaration['requiredAuthorities']}
        for row in collection['authorityResults']:
            sampled=_timestamp(row['sampledAt']);starts.append(sampled)
            ends.extend((_timestamp(row['expiresAt']),sampled+timedelta(microseconds=members[row['authorityRef']]['freshness']['maxAgeMicros'])))
            for fact in row['facts']:
                issued,expires=map(_timestamp,(fact['issuedAt'],fact['expiresAt']))
                if issued>upper:ends.append(issued) # Known future veto cannot be crossed by an old ALLOW.
                elif expires>upper:starts.append(issued);ends.append(expires)
        def render(value):return value.isoformat(timespec='microseconds').replace('+00:00','Z')
        window=dict(notBefore=render(max(starts)),notAfter=render(min(ends)))
        check_interval(window['notBefore'],window['notAfter'],clock['lower'],clock['upper'])
        # This repeated observation detects an in-service race; only native B
        # comparison can close the later observation-to-commit interval.
        if (canonicalize(self.native_heads())!=canonicalize(native)
                or canonicalize(self.authority_heads())!=canonicalize(heads)):
            raise ValueError('HEADS_CHANGED_DURING_VERIFICATION')
        statement=dict(version='psp-intake-decision/1',purpose='PRE_NATIVE_COMPARE_ONLY',verifierRef=self.verifier_ref,
            decision='ALLOW',verificationKind=intake['authentication'],
            nativeCommandBytesDigest='sha256:'+hashlib.sha256(native_command_bytes).hexdigest(),
            nativeCaller=dict(tenantId=caller.tenant_id,authorityDomain=caller.authority_domain,
                subjectRef=caller.subject_ref,logicalClientId=caller.logical_client_id),
            operationContract=declaration['operationContract'],coverageScope=scope,
            declarationDigest=self.digest(declaration),collectionDigest=self.digest(collection),intakeDigest=self.digest(intake),
            requiredAuthoritySetDigest=self.digest(declaration['requiredAuthorities']),authorityHeadVector=heads,
            decisionReadSet=native,evaluatedClockInterval=clock,validityWindow=window,
            authenticatedOriginals=[dict(digest=r.digest,authorityRef=r.authority_ref,role=r.role,purpose=r.purpose,
                policyDigest=r.policy_digest,notBefore=r.authenticated_not_before,notAfter=r.authenticated_not_after,
                signedOriginalDigest=r.authenticated_original_digest,publicKeyDigest=r.authenticated_key_digest) for r in verified])
        # Output objects cannot alias the service owner's fixed policy/context.
        statement=json.loads(canonicalize(statement))
        envelope=dict(statement=statement,signature=self.key.sign(DECISION_CONTEXT+canonicalize(statement)).hex())
        return dict(status='SIGNED_PRE_NATIVE_COMPARE_ARTIFACT',envelope=envelope,nativeCommitReady=False,
            nativeAdoption='NOT_IMPLEMENTED',qualification='NOT_ISSUED',certification='NOT_CERTIFIED',proof='NOT_PROVEN',
            formalRowsAccepted=0,publicWritesEnabled=False)
