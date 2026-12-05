"""Signing authority held only by the live native parent, never its controllers."""
from copy import deepcopy
from datetime import datetime
import hashlib
from kernel_client import canonical

def sha(value):return hashlib.sha256(canonical(value)).hexdigest()
def instant(value):
    try:
        result=datetime.strptime(value,'%Y-%m-%dT%H:%M:%S.%fZ')
        if len(value)!=24 or result.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'!=value:raise ValueError()
        return result
    except (ValueError,TypeError):raise RuntimeError('FIRST_SEND_TIME_INVALID') from None

class PurchaseOwnerAuthority:
    def __init__(self,owner,key,registered_public_key):
        if key.public_key().public_bytes_raw().hex()!=registered_public_key:raise RuntimeError('FIRST_SEND_OWNER_KEY_MISMATCH')
        self.owner=owner;self.key=key;self.registration=None;self.frozen=None;self.frozen_grant=None
    def signed(self,statement,prefix):
        return dict(statement=deepcopy(statement),signature=self.key.sign(prefix+hashlib.sha256(canonical(statement)).digest()).hex())
    def checkpoint(self,digest):
        journal=self.owner.export_unsigned();origin=self.owner.current_origin
        if self.registration is not None:
            if self.registration['statement']['checkpointDigest']!=digest:raise RuntimeError('FIRST_SEND_CHECKPOINT_CHANGED')
            return deepcopy(self.registration)
        if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):raise RuntimeError('FIRST_SEND_CHECKPOINT_INVALID')
        if not self.owner.unforwarded(origin['attempt']):raise RuntimeError('PIPE_OWNER_POSSIBLY_FORWARDED')
        entry=self.owner.record(dict(event='FIRST_SEND_CHECKPOINT'),kind='CHECKPOINT',body=dict(actionId=origin['action'],attemptId=origin['attempt'],checkpointDigest=digest))
        statement=dict(version='first-send-owner-checkpoint/1',attemptRef=dict(tenantId=journal['origin']['tenant'],authorityDomain=journal['origin']['domain'],objectId=origin['attempt']),
            installationId=journal['origin']['installationId'],origin=journal['origin'],checkpointDigest=digest,ownerHead=entry['sha256'])
        self.registration=self.signed(statement,b'agentos-first-send-checkpoint/1\0');return deepcopy(self.registration)
    def freeze(self):
        # Read even for an exact replay: in-memory continuity must still agree
        # with the FULL original journal; disk alone cannot recreate authority.
        self.owner.export_unsigned()
        if self.registration is None:raise RuntimeError('FIRST_SEND_OWNER_CHECKPOINT_REQUIRED')
        if self.frozen is None:
            origin=self.owner.current_origin
            self.frozen_grant=origin['grantDigest']
            self.frozen=self.owner.freeze(origin['attempt'],self.frozen_grant,self.registration['statement']['checkpointDigest'])
        return deepcopy(self.frozen)
    def refresh_after_exit(self,authorization=None):
        """Called with the original Popen births still retained, after wait.

        No wrapper can reconstruct these handles from the journal or its PIDs.
        The full append-only history is frozen again; possible forwarding fails.
        """
        origin=self.owner.current_origin;grant=origin['grantDigest']
        if authorization is not None:
            envelope=deepcopy(authorization);digest=envelope.pop('authorizationDigest',None);g=authorization.get('grant',{})
            if (sha(envelope)!=digest or authorization.get('authorizationRef')!=sha(g)
                or g.get('attempt_id')!=origin['attempt'] or g.get('subject_id')!=origin['action']
                or g.get('mapped_request_digest')!=origin['mappingDigest'] or g.get('purpose')!='EXECUTE'):
                raise RuntimeError('FIRST_SEND_OWNER_ORIGINAL_CHANGED')
            grant=authorization['authorizationRef']
            for role,birth in self.owner.births.items():
                if birth['state']!='EXITED':raise RuntimeError('FIRST_SEND_OWNER_AUTHORIZED_EXIT_REQUIRED')
                self.owner.record(dict(event='GRANT_BOUND'),kind='GRANT_BOUND',body=dict(birth['scope'],identity=birth['identity'],grantSha256=grant,authorizationRef=grant))
                birth['boundGrant']=grant
        self.frozen=self.owner.freeze(origin['attempt'],grant,self.registration['statement']['checkpointDigest']);self.frozen_grant=grant
        return deepcopy(self.frozen)
    def sign(self,scope,not_before,not_after):
        frozen=self.freeze();registration=self.registration['statement'];origin=self.owner.current_origin
        expected=dict(tenant=registration['origin']['tenant'],domain=registration['origin']['domain'],installationId=registration['installationId'],
            actionId=origin['action'],rootAttemptId=origin['attempt'],oldAttemptId=origin['attempt'],oldMappingDigest=origin['mappingDigest'],oldGrantDigest=self.frozen_grant,
            checkpointDigest=registration['checkpointDigest'],checkpointOwnerHead=registration['ownerHead'],ownerOrigin=frozen['journal']['origin'],actors=frozen['actors'],birthIds=frozen['birthIds'],notCreated=frozen['notCreated'])
        if any(scope.get(k)!=v for k,v in expected.items()):raise RuntimeError('FIRST_SEND_OWNER_ORIGINAL_CHANGED')
        if not instant(not_before)<instant(not_after)<=instant(scope['businessNotAfter']):raise RuntimeError('FIRST_SEND_TIME_INVALID')
        if not self.owner.unforwarded(origin['attempt']):raise RuntimeError('PIPE_OWNER_POSSIBLY_FORWARDED')
        statement=dict(version='first-send-owner-proof/1',purpose='UNFORWARDED_EXECUTE',scope=scope,notBefore=not_before,notAfter=not_after,ownerAliveWithCreationHandles=True,journal=frozen['journal'])
        return self.signed(statement,b'agentos-first-send-owner/1\0')
