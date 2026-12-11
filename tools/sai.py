import struct
PW=bytes([0x61,0xf9,0x53,0x7c])
def crypt(data, dec=True):
    k=int.from_bytes(PW,'little'); out=bytearray(len(data))
    for i,b in enumerate(data):
        k=(k*0x3d09)&0xffffffff; t=(k>>16)&0xff
        out[i]=(b-t)&0xff if dec else (b+t)&0xff
    return bytes(out)
def read_sai(path):
    d=open(path,'rb').read()
    assert d[:4]==b'SDO\0'
    n,ns,unk=struct.unpack_from('<iii',d,4)
    attrs=crypt(d[16:16+n*16]); names=crypt(d[16+n*16:16+n*16+ns])
    ents=[]
    for i in range(n):
        fid,size,off,no=struct.unpack_from('<iiii',attrs,i*16)
        nm=names[no:names.index(b'\0',no)].decode('gbk','replace')
        ents.append(dict(id=fid,size=size,off=off,name=nm))
    return ents
