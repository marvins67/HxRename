"""Independent comparison of the two modern MIC string regions."""
import struct
import zlib


def compare_modern(stock, modified):
    def need(ok, what):
        if not ok:
            raise ValueError(what)
    need(len(stock)==len(modified)==0xcc3bc,'Taille Entry 4')
    start, size, count = 512, 0x19a77, 4243
    base = start+8+count*12
    need(struct.unpack_from('<2I',stock,start)==struct.unpack_from('<2I',modified,start)==(count,size),'En-tête chaînes')
    allowed=bytearray(len(stock))
    allowed[16:20]=b'\1'*4
    groups=((2054,2085),(2146,2156))
    targets=set(range(2054,2066))|set(range(2069,2081))|set(range(2146,2156))
    short=set(range(2069,2081))|set(range(2151,2156))
    def record(data,i):
        return struct.unpack_from('<III',data,start+8+12*i)
    def read(data,i):
        off,ident,n=record(data,i)
        end=base+off+n
        need(base<=base+off<=end<start+size and data[end]==0,'Bornes chaîne MIC')
        name=data[base+off:end]
        need(b'\0' not in name,'NUL interne')
        return name
    changed=0
    for lo,hi in groups:
        a,_,_=record(stock,lo)
        end,_,_=record(stock,hi)
        allowed[base+a:base+end]=b'\1'*(end-a)
        p=a
        for i in range(lo,hi):
            o,h,n=record(stock,i)
            q,k,m=record(modified,i)
            need(q==p and k==h and q+m<end,'Offset/identifiant MIC modifié')
            old,new=read(stock,i),read(modified,i)
            need(zlib.crc32(old)==h,'CRC chaîne stock')
            need(old==new or i in targets,'Chaîne non MIC modifiée')
            if old!=new:
                need(0<len(new)<=(8 if i in short else 19) and all(32<=c<127 for c in new),'Libellé MIC invalide')
                changed+=1
            r=start+8+12*i
            allowed[r:r+4]=b'\1'*4
            allowed[r+8:r+12]=b'\1'*4
            p=q+m+1
        need(not any(modified[base+p:base+end]),'Remplissage MIC non nul')
    need(all(a==b or ok for a,b,ok in zip(stock,modified,allowed)),'Modification hors zones MIC autorisées')
    need(struct.unpack_from('<I',modified,16)[0]==zlib.crc32(modified[start:start+size]),'CRC interne Entry 4')
    return changed
