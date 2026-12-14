#!/usr/bin/env python3
"""Vérificateur indépendant de HxRenameLT, sans import du générateur."""
import argparse
import hashlib
import pathlib
import struct
import sys
import zlib
from array import array
from operator import mul

from verify_modern import compare_modern

STOCK = '7505704bd858864e38147e776b3cb7b2'


def need(ok, what):
    if not ok:
        raise ValueError(what)


def u32(data, offset, endian='>'):
    return struct.unpack_from(endian+'I', data, offset)[0]


def decode(payload):
    a = array('I', payload)
    need(a.itemsize == 4, 'Taille mot machine invalide')
    a.byteswap()
    return a.tobytes()


def inspect(path):
    raw = path.read_bytes()
    need(raw[:4]==b'FORM' and raw[8:12]==b'L6FF' and u32(raw,4)==len(raw)-8, 'FORM')
    chunks = []
    off = 12
    while off < len(raw):
        tag, n = struct.unpack_from('>4sI', raw, off)
        off += 8
        need(off+n<=len(raw), 'Chunk tronqué')
        chunks.append((tag,raw[off:off+n]))
        off += n  # LT: data final sans padding
    need([tag for tag,_ in chunks]==[b'HEAD',b'dinf',b'data'], 'Chunks LT')
    head, info, comp = (data for _,data in chunks)
    need(len(head)==52 and len(info)==16, 'HEAD/dinf')
    need(head[:16]==bytes.fromhex('00010000020101000021000400000001') and head[36:]==bytes(16), 'Produit LT')
    need(struct.unpack('>4I',info)==(0,0x02010100,0,0x56182e8), 'dinf LT')
    obj = zlib.decompressobj()
    data = obj.decompress(comp,0x56182e9)
    need(obj.eof and not obj.unused_data and not obj.unconsumed_tail, 'Fin zlib')
    need(len(data)==u32(head,16)==0x56182e8 and hashlib.md5(data).digest()==head[20:36], 'Taille/MD5')
    need(data[:4]==b'L6IA' and u32(data,20)==16, 'L6IA LT')
    entries=[]
    pos=0x1c
    for i in range(16):
        typ, count, a, b = u32(data,pos+4),u32(data,pos+12),u32(data,pos+16),u32(data,pos+20)
        need(u32(data,pos-4)==i and u32(data,pos)==0x03800000 and typ==([2,3]+[6]*14)[i],f'Entry {i} index/type')
        end=pos+36+count*4
        n=u32(data,pos+44)
        need(count>=129 and end-4<=len(data) and n==count*4-512 and u32(data,pos+32)==0x56112603, f'Entry {i} taille')
        words=array('I',data[pos+32:pos+32+count*4])
        if sys.byteorder=='little': words.byteswap()
        # Somme pondérée indépendante de l'accumulation du générateur.
        need((sum(words)&0xffffffff,sum(map(mul,words,range(len(words),0,-1)))&0xffffffff)==(a,b),f'Entry {i} Fletcher')
        image=decode(data[pos+544:pos+544+n])
        need(zlib.crc32(image)==u32(data,pos+40),f'Entry {i} CRC')
        magic=u32(image,0,'<')
        if magic==0x230b0c5e:
            size=u32(image,4,'<')
            need(52<=size<=len(image) and zlib.crc32(image[52:size])==u32(image,8,'<'),f'Entry {i} CRC image')
        elif magic==0x4023245e:
            size,start,check,length=struct.unpack_from('<4I',image,8)
            need(size==len(image) and 0<start<=size-length and zlib.crc32(image[start:start+length])==check,f'Entry {i} CRC DB')
        elif magic==0x28267e5e:
            need(4*u32(image,20,'<')==len(image),f'Entry {i} graphes')
        entries.append((data[pos-4:end-4],image))
        pos=end
    need(pos-4==len(data), 'Fin L6IA')
    print(f'{path.name}: 16 entrées OK ; MD5 {hashlib.md5(raw).hexdigest()}')
    return raw,entries,data[:24]


def permitted(image):
    segments=[]
    p=52
    for _ in range(4):
        length,base,next_p=struct.unpack_from('<3I',image,p)
        need(next_p==p+12+length and next_p<=len(image),'Segment')
        segments.append((base,length,p+12)); p=next_p
    need(p==len(image),'Fin segments')
    def fo(va,n):
        for base,length,p in segments:
            if 0<=va-base<=length-n: return p+va-base
        raise ValueError('Adresse hors segment')
    def read(va): return u32(image,fo(va,4),'<')
    table=fo(read(0x280e0824),823*44)
    slots=[(table+44*i+4,16) for i in range(823)]
    for i in range(76):
        va,n=read(0x2813abb8+4*i),read(0x2813ace8+4*i)
        if n:
            start=fo(va,n*48)
            slots.extend((start+48*j+14,26) for j in range(n))
    need(len(slots)==823+1056,'Nombre champs')
    slots.extend((0xae524+20*i,20) for i in range(16))
    slots.extend((0x13f658+24*i,20) for i in range(16))
    return slots


def compare(stock, modified, canary3=False, modern_mics=False, short_models=False):
    raw0,e0,archive0=inspect(stock)
    raw1,e1,archive1=inspect(modified)
    need(archive0==archive1,'En-tête L6IA modifié')
    need(hashlib.md5(raw0).hexdigest()==STOCK,'Référence non officielle')
    need(raw0[:4]+raw0[8:40]+raw0[56:100]==raw1[:4]+raw1[8:40]+raw1[56:100],'Métadonnées HXF modifiées')
    if canary3:
        need(all(e0[i]==e1[i] for i in range(1,16) if i!=4),'Entrées non ciblées modifiées')
        need(hashlib.sha256(e1[0][0]).hexdigest()=='56237b57038056ccea423be3bd1d2268a5c542a15ffb79cd46617dab42071da9','Entry 0 différente du canary2')
        old,new=e0[4][1],e1[4][1]
        h0,h1=e0[4][0][:548],e1[4][0][:548]
        need(h0[:20]+h0[28:44]+h0[48:]==h1[:20]+h1[28:44]+h1[48:],'Métadonnées Entry 4 modifiées')
        expected=bytearray(old)
        need(old[0x1201c:0x12027]==b'57 Dynamic\0','Micro moderne stock inattendu')
        expected[0x1201c:0x12026]=b'Shure SM57'
        struct.pack_into('<I',expected,16,zlib.crc32(expected[0x200:0x19c77]))
        need(expected==new,'Entry 4 différente du changement autorisé')
        print('Entry 4 : un champ moderne ; 14 octets texte/CRC ; 14 autres entrées intactes.')
    elif modern_mics:
        need(all(e0[i]==e1[i] for i in range(1,16) if i!=4),'Entrées non ciblées modifiées')
        h0,h1=e0[4][0][:548],e1[4][0][:548]
        need(h0[:20]+h0[28:44]+h0[48:]==h1[:20]+h1[28:44]+h1[48:],'Métadonnées Entry 4 modifiées')
        modern_count=compare_modern(e0[4][1],e1[4][1])
        print(f'Entry 4 : {modern_count} libellés MIC modifiés ; autres chaînes et identifiants préservés.')
    else:
        need(e0[1:]==e1[1:],'Entrées 1..15 modifiées')
    a,b=e0[0][1],e1[0][1]
    need(len(a)==len(b)==0x178008,'Taille application')
    # L'en-tête L6IA de l'Entry 0 ne peut changer que ses deux Fletcher et son CRC.
    h0,h1=e0[0][0][:548],e1[0][0][:548]
    need(h0[:20]+h0[28:44]+h0[48:]==h1[:20]+h1[28:44]+h1[48:],'Métadonnées Entry 0 modifiées')
    allowed=bytearray(len(a)); allowed[8:12]=b'\1'*4
    changed=0
    for p,n in permitted(a):
        need(not any(allowed[p:p+n]),'Champs chevauchants')
        allowed[p:p+n]=b'\1'*n
        if short_models and n==26:
            need(len(b[p:p+n].split(b'\0',1)[0])<=16,f'Nom de menu trop long {p:#x}')
        if a[p:p+n]!=b[p:p+n]:
            changed+=1
            name,_,pad=b[p:p+n].partition(b'\0')
            need(bool(name) and all(32<=c<127 for c in name) and not any(pad) and (n==16 or len(name)<n),f'Champ invalide {p:#x}')
    need(all(x==y or ok for x,y,ok in zip(a,b,allowed)),'Modification hors champs autorisés')
    if canary3:
        need(changed==20,'Nombre de champs Entry 0 inattendu')
        print(f'Comparaison OK : {changed} champs Entry 0 + 1 champ Entry 4 ; Entry 0 identique au canary2.')
    elif modern_mics:
        print(f'Comparaison OK : {changed} champs Entry 0 + {modern_count} champs Entry 4 ; 14 autres entrées intactes.')
    else:
        print(f'Comparaison OK : {changed} champs ; {sum(x!=y for x,y in zip(a,b))} octets Entry 0 ; entrées 1..15 identiques.')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('firmware',type=pathlib.Path)
    p.add_argument('--stock',type=pathlib.Path,help='Comparer au firmware LT officiel et vérifier les champs modifiés')
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--canary3',action='store_true',help='Autoriser uniquement la modification Entry 4 du troisième test (avec --stock)')
    mode.add_argument('--modern-mics',action='store_true',help='Autoriser les zones MIC de la version 1.2 (avec --stock)')
    p.add_argument('--short-models',action='store_true',help='Vérifier la limite de 16 octets des noms de menus (1.2.1, avec --stock)')
    a=p.parse_args()
    if (a.canary3 or a.modern_mics or a.short_models) and not a.stock: p.error('Ce mode exige --stock')
    try:
        if a.stock: compare(a.stock,a.firmware,a.canary3,a.modern_mics,a.short_models)
        else: inspect(a.firmware)
    except (ValueError,OSError,struct.error,zlib.error) as e:
        print('ERREUR :',e,file=sys.stderr); return 1
    return 0


if __name__=='__main__':
    sys.exit(main())
