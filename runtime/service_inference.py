"""Use the original B position, D journal and independent Provider observations."""

from hashlib import sha256
from threading import RLock

from kernel_client import canonical, submit_work_extension


class ServiceInference:
    def __init__(self, rpc, work_ref, deadline, sender, provider, *, role='operator', egress_role='egress'):
        self.rpc = rpc
        self.work = work_ref
        self.deadline = deadline
        self.sender = sender
        self.provider = provider
        self.role = role
        self.egress_role = egress_role
        self.channel = RLock()

    def head(self, position, *, delivery=False, witnesses=None):
        role = self.egress_role if delivery else self.role
        return self.rpc(role, 'inference-head', {'work':self.work['objectId'],'position':position}, witnesses)

    def reserve(self, slot, manifest_ref, witnesses=None):
        return self._submit(self.head(slot), {'operation':'Reserve','slot':slot,
                            'manifestRef':manifest_ref,'policy':'fixed-inference/1','depth':'1'}, witnesses)

    def take_risk(self, step, risk_revision, predecessor_ref, profile_ref, manifest_ref, witnesses=None):
        return self._submit(self.head(step['dispatch']), dict(step, operation='TakeRisk',
                            riskRevision=risk_revision, predecessorRef=predecessor_ref,
                            profileRef=profile_ref, manifestRef=manifest_ref), witnesses)

    def install_cut(self, cut):
        with self.channel:
            self.sender.send({'installCut':cut})
            return self._read_sender()

    def dispatch(self, position, witnesses=None):
        with self.channel:
            head = self.head(position, delivery=True, witnesses=witnesses)
            packet = head['delivery'] if head['original'] is not None else None
            if packet is None:
                raise RuntimeError('ORIGINAL_SEND_UNAVAILABLE')
            self.sender.send(packet)
            approved = False
            invoked = False
            while True:
                message = self.sender.receive()
                event = message.get('event')
                if event is None:
                    return self._result(message)
                if event == 'recheck' and message.get('grant') == packet['grant']:
                    try:
                        allowed = self.rpc(self.egress_role, 'recheck-send', {'grant':packet['grant']}, witnesses)
                        approved = allowed is True
                    except (RuntimeError, OSError):
                        approved = False
                    self.sender.send({'ok':approved})
                elif (event == 'transport' and approved and not invoked and message.get('mapping') == packet['mapping']
                      and message.get('purpose') == 'EXECUTE'):
                    invoked = True
                    try:
                        result = self.provider.call({'method':'invoke','mapping':packet['mapping']})
                        self.sender.send({'ok':result})
                    except (RuntimeError, OSError, TimeoutError, EOFError):
                        self.sender.send({'error':'ORIGINAL_PROVIDER_REPLY_UNAVAILABLE'})
                else:
                    self.sender.send({'error':'ORIGINAL_EGRESS_FRAME_MISMATCH'})

    def recover(self, position):
        head = self.head(position)
        original = head['original']
        if original is None:
            raise RuntimeError('ORIGINAL_POSITION_REQUIRED')
        request = original['providerRequestId']
        generic = position in ('Candidate', 'DomainReview')
        selector = {'slot':position} if generic else {'dispatch':original['dispatch']}
        unavailable = []
        rejected = {}
        if original['resultState'] != 'CONFIRMED':
            query = {'method':'query','request':request,'contextDigest':original['contextDigest']}
            self._observe(head, selector, generic, query, 'Result', 'source', unavailable, rejected)
        if original['billState'] != 'FINAL':
            self._observe(head, selector, generic, {'method':'bill','request':request}, 'Bill', 'meters', unavailable, rejected)
        result = self.head(position)['original']
        if unavailable:
            result['unavailable'] = unavailable
        if rejected:
            result['rejected'] = rejected
        return result

    def read_result(self, position, witnesses):
        return self.head(position, witnesses=witnesses).get('result')

    def _observe(self, head, selector, generic, query, kind, group, unavailable, rejected):
        try:
            value = self.provider.call(query)
        except (RuntimeError, OSError, TimeoutError, EOFError):
            unavailable.append(kind)
            return
        if not isinstance(value, dict):
            rejected[kind] = 'INVALID_PROVIDER_OBSERVATION'
            return
        if value.get('state') in ('UNKNOWN','NOT_FOUND') or kind == 'Bill' and value.get('final') is False:
            return
        evidence = sha256(canonical(value)).hexdigest()
        operation = 'Observe' + ('' if generic else 'Risk') + kind
        try:
            self._submit(head, dict(selector, operation=operation, evidence=evidence), {group:{evidence:value}})
        except RuntimeError as error:
            rejected[kind] = str(error)

    def _submit(self, head, payload, witnesses):
        return submit_work_extension(self.rpc, self.role, self.work, head['workRevision'], self.deadline,
                                     'InferenceS4', 'inference-s4-1', payload, witnesses)

    def _read_sender(self):
        return self._result(self.sender.receive())

    @staticmethod
    def _result(message):
        if 'error' in message:
            raise RuntimeError(str(message['error']))
        return message['result']
