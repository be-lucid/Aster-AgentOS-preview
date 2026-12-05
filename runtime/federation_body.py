"""Private Host bounded body transport; the final B adoption verifies identity/digest."""
CHUNK=65536
MAX_BODY=1024*1024

def transfer_body(source,target,message_id,artifact):
    body=bytearray();total=None
    while total is None or len(body)<total:
        offset=len(body)
        part=source('federation-body-export',{'messageId':message_id,'artifact':artifact,'offset':str(offset)})
        if part.get('offset')!=str(offset):raise ValueError('BODY_CHUNK_RANGE')
        size=part.get('totalBytes')
        if not isinstance(size,str) or not size.isascii() or not size.isdecimal() or size!=str(int(size)):raise ValueError('BODY_CHUNK_LIMIT')
        size=int(size)
        if not 0<size<=MAX_BODY or total is not None and total!=size:raise ValueError('BODY_CHUNK_LIMIT')
        total=size
        chunk=bytes.fromhex(part['bodyHex'])
        if not chunk or len(chunk)>CHUNK or offset+len(chunk)>total:raise ValueError('BODY_CHUNK_LIMIT')
        staged=target('federation-body-adopt',{'messageId':message_id,'artifact':artifact,'offset':str(offset),'totalBytes':str(total),'bodyHex':chunk.hex()})
        received=staged.get('receivedBytes')
        if (staged.get('state')!='STAGED_VOLATILE' or not isinstance(received,str)
            or not received.isascii() or not received.isdecimal() or received!=str(int(received))
            or not offset+len(chunk)<=int(received)<=total):raise ValueError('BODY_UPLOAD_CONFLICT')
        body.extend(chunk)
    result=target('federation-body-adopt',{'messageId':message_id,'artifact':artifact,'stagedBody':True})
    return bytes(body),result
