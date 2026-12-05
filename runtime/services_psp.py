"""Private Services owner for explicit PSP library routes. No network listener."""
import hashlib,importlib,json,sys
from pathlib import Path
from threading import RLock,Lock
import kernel_client

_REGISTRY_LOCK=Lock()
_BASE='CANONICAL_PSP_READSET_AND_RECOVERY_ONLY_MIGRATION/1'
_FEATURES={
 'CURRENT_READ':('publicCurrentProjection','NATIVE_CURRENT_PROJECTION/1','public_current_reader','NativePublicCurrentReader'),
 'ORIGINAL_QUERY':('publicOriginalQueryMapping','NATIVE_ORIGINAL_QUERY/1','public_original_query_gateway','NativePublicOriginalQuery'),
 'SIGNED_BILL_ADOPTION':('publicBillObservation','NATIVE_SIGNED_BILL_ADOPTION/1','public_signed_bill_adopter','PublicSignedBillAdopter'),
 'ADMISSION':('privateNativePsp',_BASE,'public_native_gateway','NativePublicGateway')}
def _sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def _load(path,pin):
 path=Path(path)
 if path.stat().st_size>32*1024*1024:raise ValueError('PSP_MANIFEST_LIMIT')
 raw=path.read_bytes()
 if hashlib.sha256(raw).hexdigest()!=pin:raise ValueError('PSP_MANIFEST_PIN_MISMATCH')
 value=json.loads(raw)
 if not isinstance(value,dict):raise ValueError('PSP_MANIFEST_REQUIRED')
 return value

class PSPServicesConfig:
 def __init__(self,*,source_manifest,source_pin,target_manifest,target_pin,features,role_profiles,admin_role,routes_factory,enabled=False,work_authorizations=None):
  if (type(enabled) is not bool or not isinstance(features,(tuple,list)) or not features or len(set(features))!=len(features)
      or any(feature not in _FEATURES for feature in features) or not isinstance(role_profiles,dict) or not callable(routes_factory)):raise ValueError('PSP_SERVICES_CONFIGURATION')
  self.source_manifest=Path(source_manifest);self.source_pin=source_pin;self.target_manifest=Path(target_manifest);self.target_pin=target_pin
  self.features=tuple(features);self.role_profiles=dict(role_profiles);self.admin_role=admin_role;self.routes_factory=routes_factory;self.enabled=enabled;self.work_authorizations=work_authorizations
 def descriptors(self):
  source=_load(self.source_manifest,self.source_pin);target=_load(self.target_manifest,self.target_pin)
  # Source declares the minimum public profile that must survive rollback.
  for field in ('privateNativePsp','expiredOriginalDisposition','publicCurrentProjection','publicOriginalQueryMapping','publicBillObservation'):
   if field in source and source[field]!=target.get(field):raise ValueError('PSP_TARGET_PROFILE_UNSUPPORTED:'+field)
  if target.get('privateNativePsp')!=_BASE:raise ValueError('PSP_NATIVE_PROFILE_UNSUPPORTED')
  for feature in self.features:
   field,version,_,_=_FEATURES[feature]
   if target.get(field)!=version:raise ValueError('PSP_TARGET_PROFILE_UNSUPPORTED:'+field)
  return target
 def validate(self,permissions,principals):
  if not self.enabled:return
  kernel_client.validate_psp_role_profiles(permissions,principals,self.role_profiles,self.work_authorizations)
  if self.role_profiles.get(self.admin_role)!='CONFIGURATION_ADMIN':raise ValueError('PSP_CONFIGURATION_ADMIN_REQUIRED')
  target=self.descriptors()
  if Path(target['root']).resolve()!=Path(kernel_client.ROOT).resolve():raise ValueError('PSP_KERNEL_TARGET_ROOT_MISMATCH')
 def create(self,kernel):return PSPServicesOwner(self,kernel)

class PSPServicesOwner:
 def __init__(self,config,kernel):
  self.config=config;self.kernel=kernel;self.lock=RLock();self.state='CREATED';self.routes={};self.resources=[];self.installation_id=None
 def _verify_runtime(self,target):
  files=target['files'];expected=Path(target['root']).resolve()/'target/debug/kernel-host.exe';actual=Path(self.kernel.command_line[0]).resolve()
  if actual!=expected or _sha(actual)!=files['target/debug/kernel-host.exe']:raise ValueError('PSP_SELECTED_HOST_BINARY_MISMATCH')
  process=getattr(self.kernel,'process',None)
  if process is not None and Path(process.args[0]).resolve()!=expected:raise ValueError('PSP_RUNNING_HOST_TARGET_MISMATCH')
  for name in ('kernel_client','host_queue','v40_host_queue'):
   module=importlib.import_module(name)
   if _sha(module.__file__)!=files['runtime/'+name+'.py']:raise ValueError('PSP_LOADED_RUNTIME_MISMATCH:'+name)
  if _sha(__file__)!=files['runtime/services_psp.py']:raise ValueError('PSP_SERVICES_CODE_MISMATCH')
  dependencies={'native_host_auth','native_time','public_rollback_profile','public_current_reader'}
  for feature in self.config.features:
   dependencies.add(_FEATURES[feature][2])
   if feature in ('ORIGINAL_QUERY','SIGNED_BILL_ADOPTION'):dependencies.add('public_original_query_mapping')
   if feature=='SIGNED_BILL_ADOPTION':dependencies.add('native_meter_client')
   if feature=='ADMISSION':dependencies.update(('public_native_mapping','native_decision_client','decision_receipts','signed_originals','psp_assurance_intake'))
  for name in dependencies:
   module=importlib.import_module(name)
   if _sha(module.__file__)!=files['private/psp_assurance/'+name+'.py']:raise ValueError('PSP_LOADED_LIBRARY_MISMATCH:'+name)
  if 'SIGNED_BILL_ADOPTION' in self.config.features:
   for name in ('purchase_billing','purchase_billing_service'):
    if _sha(importlib.import_module(name).__file__)!=files['runtime/'+name+'.py']:raise ValueError('PSP_LOADED_BILLING_MISMATCH:'+name)
 def own(self,resource):
  with self.lock:
   if self.state!='STARTING' or not callable(getattr(resource,'close',None)):raise ValueError('PSP_RESOURCE_OWNERSHIP_SCOPE')
   if any(existing is resource for existing in self.resources):raise ValueError('PSP_DUPLICATE_RESOURCE_OWNERSHIP')
   self.resources.append(resource);return resource
 def start(self):
  with self.lock:
   if self.state!='CREATED':raise RuntimeError('PSP_SERVICES_ALREADY_STARTED')
   if not self.config.enabled:self.state='DISABLED';return
   with _REGISTRY_LOCK:
    original=getattr(self.kernel,'_psp_services_owner',None)
    if original is not None and original.state not in ('CLOSED','DISABLED'):raise RuntimeError('PSP_SERVICES_ORIGINAL_OWNER_NOT_CLOSED')
    self.kernel._psp_services_owner=self
   self.state='STARTING'
   try:
    target=self.config.descriptors();self._verify_runtime(target)
    basis=self.kernel.rpc(self.config.admin_role,'psp-prepare');installation=basis.get('installationId')
    if not isinstance(installation,str) or not installation:raise ValueError('PSP_ACTUAL_INSTALLATION_REQUIRED')
    self.installation_id=installation
    routes=self.config.routes_factory(self.kernel,target,self)
    if not isinstance(routes,dict) or set(routes)!=set(self.config.features):raise ValueError('PSP_TYPED_ROUTES_REQUIRED')
    for feature,route in routes.items():
     _,_,module,name=_FEATURES[feature]
     if type(route) is not getattr(importlib.import_module(module),name) or route.auth.kernel is not self.kernel:raise ValueError('PSP_TYPED_ROUTE_OR_KERNEL_MISMATCH')
     actual=route.mapping.installation_ref if feature=='ORIGINAL_QUERY' else route.meter.installation_ref if feature=='SIGNED_BILL_ADOPTION' else route.installation_ref
     if actual!=installation:raise ValueError('PSP_ROUTE_INSTALLATION_MISMATCH')
     if feature=='SIGNED_BILL_ADOPTION' and route.meter.auth.kernel is not self.kernel:raise ValueError('PSP_METER_KERNEL_MISMATCH')
    self.routes=dict(routes)
    self.state='RUNNING'
   except BaseException:
    self.state='FAILED';raise
 def capabilities(self):
  with self.lock:return dict(state=self.state,features=list(self.routes) if self.state=='RUNNING' else [],installationId=self.installation_id,publicNetworkListenerEnabled=False,qualification='NOT_ISSUED',certification='NOT_CERTIFIED',proof='NOT_PROVEN')
 def request(self,feature,bearer,raw):
  with self.lock:
   if self.state!='RUNNING':raise RuntimeError('PSP_SERVICES_NOT_RUNNING')
   if feature not in self.routes:raise ValueError('PSP_ROUTE_NOT_ENABLED')
   route=self.routes[feature]
   return route.read_current_wire(bearer,raw) if feature=='CURRENT_READ' else route.apply_wire(bearer,raw)
 def negotiate(self,bearer,operations):
  with self.lock:
   if self.state!='RUNNING':raise RuntimeError('PSP_SERVICES_NOT_RUNNING')
   if 'ADMISSION' not in self.routes:raise ValueError('PSP_ROUTE_NOT_ENABLED')
   return self.routes['ADMISSION'].negotiate(bearer,operations)
 def close(self):
  with self.lock:
   if self.state=='CLOSED':return
   self.state='CLOSING'
   for route in self.routes.values():
    if hasattr(route,'enabled'):route.enabled=False
    if hasattr(route,'development_enabled'):route.development_enabled=False
   for resource in list(reversed(self.resources)):
    try:
     receipt=resource.close()
     if receipt is not None and (not isinstance(receipt,dict) or receipt.get('cleanupComplete') is not True
          or receipt.get('waitCompleted',True) is not True or receipt.get('jobZeroActive',True) is not True):raise RuntimeError('PSP_RESOURCE_CLEANUP_NOT_CONFIRMED')
    except BaseException as error:
     # Earlier acquisitions may be leases backing this still-unknown actor.
     # Preserve them and the original owner; retry this same closure first.
     raise RuntimeError('PSP_OWNED_RESOURCE_CLOSE_UNKNOWN') from error
    else:self.resources=[existing for existing in self.resources if existing is not resource]
   self.state='CLOSED'
