#!/usr/bin/env python3
"""Generate tiny deterministic ONNX fixtures without extra build dependencies.
Field numbers follow https://github.com/onnx/onnx/blob/v1.17.0/onnx/onnx.proto3.
Every generated graph is also executed by the native runtime in comparison tests.
"""
from pathlib import Path
import struct

def varint(n):
    out=bytearray()
    while n>127:out.append((n&127)|128);n>>=7
    out.append(n);return bytes(out)
def integer(field,n):return varint(field<<3)+varint(n)
def blob(field,v):
    if isinstance(v,str):v=v.encode()
    return varint((field<<3)|2)+varint(len(v))+v
def value(name,kind,dims):
    shape=b''.join(blob(1,integer(1,d) if isinstance(d,int) else blob(2,d)) for d in dims)
    return blob(1,name)+blob(2,blob(1,integer(1,kind)+blob(2,shape)))
def model(op,kind,output_kind=None,attribute=b''):
    names=['x','y'] if op=='Add' else ['x']
    node=b''.join(blob(1,n) for n in names)+blob(2,'output')+blob(4,op)+attribute
    graph=blob(1,node)+blob(2,'go-edge-parity')
    graph+=b''.join(blob(11,value(n,kind,['N'])) for n in names)
    graph+=blob(12,value('output',output_kind or kind,['N']))
    return integer(1,9)+blob(2,'go-edge-runtime fixtures')+blob(7,graph)+blob(8,integer(2,13))
root=Path(__file__).resolve().parents[1]/'integration/functions/onnx/models'
root.mkdir(exist_ok=True)
for name,kind in [('float32',1),('float64',11),('int64',7),('uint32',12)]:
    (root/(name+'.onnx')).write_bytes(model('Add',kind))
(root/'string-cast.onnx').write_bytes(model('Cast',8,1,blob(5,blob(1,'to')+integer(3,1)+integer(20,2))))
