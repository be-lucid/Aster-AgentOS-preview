"""Rebuild the current projection and reconcile original ContextS3 controls."""

from hashlib import sha256

from kernel_client import canonical, submit_work_extension


class ContextServices:
    def __init__(self, rpc, artifacts, work_ref, purpose, deadline, *, build_role='artifact',
                 owner_role='operator', egress_role='egress', install_cut=None, stop_binding=None):
        self.rpc = rpc
        self.artifacts = artifacts
        self.work = work_ref
        self.purpose = purpose
        self.deadline = deadline
        self.build_role = build_role
        self.owner_role = owner_role
        self.egress_role = egress_role
        self.install_cut = install_cut
        self.stop_binding = stop_binding

    def rebuild(self, names=None):
        work = self.work['objectId']
        scope = self.rpc(self.build_role, 'context-scope', {'work':work})
        if scope['purpose'] != self.purpose:
            raise RuntimeError('CONTEXT_PURPOSE_MISMATCH')
        materials = {item['objectId']:item for item in scope['materials']}
        selected = materials if names is None else names
        witnesses = {}
        for name, reference in materials.items():
            try:
                item = self.artifacts.witness(name)
            except KeyError:
                continue
            if (item['workRef'] == self.work and item['purpose'] == self.purpose
                    and item['artifactRef']['ref'] == reference):
                witnesses[name] = item
        def available(name):
            return witnesses.get(name,{}).get('available',False)
        entries = [witnesses[name]['artifactRef'] for name in selected if available(name)
                   and all(available(ref['objectId']) for ref in scope['dependencies'].get(name,()))]
        return self.rpc(self.build_role, 'context', {'work':work,'artifacts':entries,'purpose':self.purpose,
                        'expiry':min(self.deadline,scope['deadline'])}, {'artifacts':witnesses})

    def head(self):
        return self.rpc(self.owner_role, 'context-control-head', {'work':self.work['objectId']})

    def register_derivation(self, derivative, sources):
        names = [item['objectId'] for item in (derivative, *sources)]
        witnesses = {name:self.artifacts.witness(name) for name in names}
        return self.rpc(self.build_role, 'context-register-derivation',
                        {'work':self.work['objectId'],'derivative':derivative,'sources':sources},
                        {'artifacts':witnesses})

    def revoke(self, artifact_ref):
        self._submit(self.owner_role, self.head(), {'operation':'Revoke','artifactRef':artifact_ref})
        return self.reconcile()

    def reconcile(self):
        head = self.head()
        if head['status'] == 'FROZEN_PENDING':
            if self.stop_binding is not None:
                for binding in head['bindings']:
                    self.stop_binding(binding)
            if head['cut'] is not None and self.install_cut is not None:
                witness = self.install_cut(head['cut'])
                digest = sha256(canonical(witness)).hexdigest()
                self._submit(self.egress_role, head, {'operation':'ConfirmCut','witness':witness},
                             {'approvals':{digest:digest}})
            head = self.head()
        return {key:head[key] for key in ('status','contextEpoch','ownerRef')}

    def _submit(self, role, head, payload, witnesses=None):
        return submit_work_extension(self.rpc, role, self.work, head['workRevision'], self.deadline,
                                     'ContextS3', 'context-s3-1', payload, witnesses)
