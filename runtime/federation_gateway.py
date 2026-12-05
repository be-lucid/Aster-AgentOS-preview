"""Private loopback/stdio gateway: signs only immutable B outbox statements.

No Work/resource writes and no peer-supplied local permissions/witnesses.
Network TLS deployment and durable send retries belong to a later qualified transport.
"""
import hashlib
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'clients/python'))
from federation_contracts import canonical,message_payload_digest,statement_digest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class FederationGateway:
 def __init__(self,rpc,tenant,domain,installation,key_id,private_key):
  self.rpc=rpc;self.tenant=tenant;self.domain=domain;self.installation=installation;self.key_id=key_id
  self.key=Ed25519PrivateKey.from_private_bytes(private_key)
 def envelope(self,message_id):
  s=self.rpc('federation-outbox',{'messageId':message_id})
  if s['tenant']!=self.tenant or s['senderDomain']!=self.domain or s['senderInstallationId']!=self.installation:raise ValueError('LOCAL_OUTBOX_IDENTITY_MISMATCH')
  if message_payload_digest(s)!=s['payloadDigest']:raise ValueError('OUTBOX_CORRUPT')
  digest=statement_digest(s)
  return {'statement':s,'statementDigest':digest,'signature':{'keyId':self.key_id,'algorithm':'Ed25519','signature':self.key.sign(b'agentos-federation/1\0'+bytes.fromhex(digest)).hex()}}
 def receive(self,envelope):return self.rpc('federation-receive',{'envelope':envelope})
