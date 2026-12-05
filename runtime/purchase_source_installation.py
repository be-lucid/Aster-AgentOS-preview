"""Select original Source argv from the checkpoint-pinned installation only."""
import hashlib,types
from pathlib import Path


def purchase_source_args(manifest,candidate,manifest_sha256,case_root,profile):
    install=Path(candidate['root']).resolve();case=Path(case_root).resolve()
    if 'billingInstallation' not in profile:
        if 'billingSource' in profile:raise RuntimeError('BILLING_INSTALLATION_PROFILE_REQUIRED')
        image=install/candidate['images']['openjiuwen/python']
        return [image/'python/python.exe','-I','-B',install/'tools/v40_s2_source.py',case/'controller/purchase/source.db','purchase',install/'contracts/v40-reference/scenarios.json']
    path=install/'tools/v40_2_billing_profile.py'
    with path.open('rb') as stream:source=stream.read(1024*1024+1)
    if len(source)>1024*1024 or hashlib.sha256(source).hexdigest()!=candidate['files']['tools/v40_2_billing_profile.py']:
        raise RuntimeError('BILLING_PUBLIC_HELPER_CHANGED')
    module=types.ModuleType('_pinned_billing_source_profile');module.__file__=str(path)
    exec(compile(source,str(path),'exec',dont_inherit=True),module.__dict__)
    def original_context(selected_manifest,selected_pin,selected_case):
        from installation_manifest import pinned_manifest
        _,original,_=pinned_manifest(selected_manifest,selected_pin)
        if (selected_pin!=manifest_sha256 or original!=candidate
                or Path(selected_manifest).absolute()!=Path(manifest).absolute()
                or Path(selected_case).resolve()!=case):raise RuntimeError('BILLING_ORIGINAL_CONTEXT_CHANGED')
        if case==install/'evidence' or not case.is_relative_to(install/'evidence'):raise ValueError('BILLING_FRESH_CASE_SCOPE_REQUIRED')
        image=(install/candidate['images']['openjiuwen/python']).resolve()
        if not image.is_relative_to(install):raise ValueError('BILLING_LEASED_IMAGE_SCOPE_REQUIRED')
        return original,install,case,image
    # Historical verified helper bytes can retain a two-open context function.
    # Preserve its signed path identity while binding all content use here.
    module.context=original_context
    return module.declared_source_args(manifest,manifest_sha256,case,profile)
