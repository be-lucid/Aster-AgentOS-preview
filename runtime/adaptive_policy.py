"""Bounded deterministic office policy. No model scoring, network or authority."""
from collections import OrderedDict
import json

POLICY='office-adapt-1'

def choose(*,revoked=False,unknown_effect=False,hard_limit=False,diagnostic_gap=False,
           invalid_dependency=False,resolvable_gap=False,permitted_source=False,
           sufficient=False,plan_feasible=False,external_wait=False):
    if revoked:return 'STOP'
    if unknown_effect:return 'RECOVER_ORIGINAL'
    if hard_limit:return 'STOP'
    if diagnostic_gap:return 'WAIT'
    if invalid_dependency:return 'EXPLORE' if resolvable_gap and permitted_source else 'ESCALATE'
    if sufficient:return 'REVIEW'
    if plan_feasible:return 'EXPLOIT'
    if resolvable_gap and permitted_source:return 'EXPLORE'
    return 'WAIT' if external_wait else 'ESCALATE'

class FeedbackBuffer:
    """Notifications coalesce; durable facts live in B, which must be reread on gaps."""
    def __init__(self):
        self.pending=OrderedDict();self.watermarks={};self.gaps=set();self.global_gap=False
    def offer(self,event,monotonic_ms,control):
        if event['kind'] in {'REVOKED','STOP'}:
            control(event);return 'CONTROL_DELIVERED'
        key=(event['sourceRef']['objectId'],event['subjectRef']['objectId'],event['ruleVersion'])
        revision=int(event['sourceRevision']);old=self.watermarks.get(key)
        fingerprint=(revision,event['eventId'],event['digest'])
        if old:
            if revision<old[0]:return 'STALE'
            if fingerprint==old:return 'DUPLICATE'
            if revision==old[0]:self.gaps.add(key);return 'DISPUTED'
        if old is None and len(self.watermarks)>=128:
            self.global_gap=True;return 'REREAD_REQUIRED'
        self.watermarks[key]=fingerprint
        if key in self.pending:
            first,_=self.pending[key];self.pending[key]=(first,event);return 'COALESCED'
        self.pending[key]=(monotonic_ms,event)
        return 'QUEUED'
    def drain(self,monotonic_ms):
        ready=[]
        for key,(first,event) in list(self.pending.items()):
            if monotonic_ms-first>=500:ready.append(event);del self.pending[key]
        return ready
    def confirm_reread(self,watermarks):
        if len(watermarks)>128:raise ValueError('LIMIT_EXCEEDED')
        self.watermarks=dict(watermarks);self.gaps.clear();self.global_gap=False

def select_context(mandatory,optional,limit,count_tokens):
    """A binding-specific tokenizer is required; mandatory limits are never dropped."""
    if not callable(count_tokens) or limit<=0:raise ValueError('TOKEN_PROFILE_REQUIRED')
    chosen=list(mandatory)
    if count_tokens(chosen)>limit:return {'mode':'ESCALATE','reason':'MANDATORY_CONTEXT_EXCEEDS_LIMIT','entries':[]}
    for entry in sorted(optional,key=lambda e:(-e['relevance'],e['id'])):
        if count_tokens(chosen+[entry])<=limit:chosen.append(entry)
    return {'mode':'CONTINUE','entries':chosen,'omitted':[e['id'] for e in optional if e not in chosen]}

def diagnose(expected,current):
    """Expected versions and definitions come from the approved source snapshot."""
    if current is None:return 'MISSING'
    if current['revision']<expected['revision']:return 'INVALIDATED'
    if current['definition']!=expected['definition']:return 'CONFLICT'
    return 'RESOLVED'

def versioned_source(data,revision,definition):
    return ('<!--office-source:'+json.dumps({'revision':revision,'definition':definition},sort_keys=True)+'-->\n').encode()+data

def source_version(data):
    line=data.split(b'\n',1)[0].decode('utf-8')
    if not line.startswith('<!--office-source:') or not line.endswith('-->'):raise ValueError('SOURCE_VERSION_REQUIRED')
    value=json.loads(line[len('<!--office-source:'):-3])
    if set(value)!={'revision','definition'} or type(value['revision']) is not int or value['revision']<0 or not isinstance(value['definition'],str):raise ValueError('SOURCE_VERSION_INVALID')
    return value
