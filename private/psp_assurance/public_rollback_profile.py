"""Conservative, SHA-pinned public profile gate; performs no deployment or network action."""
import hashlib,json
from pathlib import Path
FIELDS=('privateNativePsp','expiredOriginalDisposition','publicCurrentProjection','publicOriginalQueryMapping','publicBillObservation')
def load(path,pin):
 raw=Path(path).read_bytes()
 if hashlib.sha256(raw).hexdigest()!=pin:raise ValueError('MANIFEST_PIN_MISMATCH')
 value=json.loads(raw)
 if not isinstance(value,dict):raise ValueError('INVALID_MANIFEST')
 return value
def compare(source,target):
 mismatches=[]
 for field in FIELDS:
  required=source.get(field)
  if required is None and field!='privateNativePsp':continue
  if not isinstance(required,str) or not required:raise ValueError('SOURCE_PROFILE_DECLARATION_INVALID')
  if target.get(field)!=required:mismatches.append(dict(field=field,required=required,target=target.get(field)))
 return dict(status='PUBLIC_PROFILE_COMPATIBLE_ONLY' if not mismatches else 'BLOCKED_TARGET_PUBLIC_PROFILE_UNSUPPORTED',profileCompatible=not mismatches,mismatches=mismatches,activationPerformed=False,nativeRollbackSupported=None,scope='DECLARED_PUBLIC_PROFILE_COMPATIBILITY_ONLY_NOT_INSTALLATION_OR_DEPLOYMENT_QUALIFICATION',formalRowsAccepted=0,qualification='NOT_ISSUED',certification='NOT_CERTIFIED',proof='NOT_PROVEN')
def preflight(source_path,source_pin,target_path,target_pin):
 return compare(load(source_path,source_pin),load(target_path,target_pin))
def construct_public_gateway(source_path,source_pin,target_path,target_pin,*,enabled=False,factory):
 if type(enabled) is not bool or not callable(factory):raise ValueError('INVALID_PUBLIC_GATEWAY_CONFIGURATION')
 source=load(source_path,source_pin);target=load(target_path,target_pin)
 if not enabled:raise RuntimeError('PUBLIC_GATEWAY_DISABLED')
 result=compare(source,target)
 if not result['profileCompatible']:raise RuntimeError('TARGET_PUBLIC_PROFILE_UNSUPPORTED:'+','.join(row['field'] for row in result['mismatches']))
 # Pass the parsed pinned target directly; do not let the caller re-read a
 # mutable descriptor between the check and construction. Actual installation,
 # writer, configuration, qualification and source checks remain with the Host.
 return factory(target)
