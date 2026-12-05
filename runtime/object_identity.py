"""String-only port of native protocol::object_id; this grants no authority.

Keep this one shared encoding for installer declarations. Native returned IDs
remain authoritative and must be checked against their original committed rows.
"""
import hashlib
import json


def object_id(kind,parts):
    if not isinstance(kind,str) or not isinstance(parts,(list,tuple)) or not all(isinstance(p,str) for p in parts):
        raise ValueError('OBJECT_ID_STRING_PARTS_REQUIRED')
    kind.encode('utf-8')
    for part in parts:part.encode('utf-8')
    joined=':'.join(parts)
    human=joined if kind in ('allocation','binding','reservation') else kind+':'+joined
    if len(human.encode('utf-8'))<=128 and (len(parts)==1 or all(':' not in p for p in parts)):
        return human
    encoded=json.dumps(dict(kind=kind,parts=list(parts)),sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')
    return 'h.'+kind+'.'+hashlib.sha256(encoded).hexdigest()
