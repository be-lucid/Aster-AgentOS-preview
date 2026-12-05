"""Bind original private authority bytes to one existing launch; no new grant."""
from copy import deepcopy


def bind(recheck,kernel,run,witnesses,boot):
    args=dict(binding=run['binding'],dispatch=run['dispatch']);original_boot=deepcopy(boot);original_witnesses=deepcopy(witnesses)
    def material():
        value=kernel.start_guard_request('supervisor',args,original_witnesses)
        return dict(configuration=value['configuration'],database=value['database'],
                    envelope=dict(request=deepcopy(value['request']),boot=deepcopy(original_boot)))
    recheck.start_guard=material
    return recheck
