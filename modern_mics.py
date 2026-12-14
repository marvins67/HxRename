"""Helix LT 3.80 modern cabinet display strings (Entry 4)."""
import struct
import zlib

# String indices, original long/short labels and default model-only labels.
MICS = (
    (2054,2069,'57 Dynamic','57 Dyn','Shure SM57','SM57'),
    (2055,2070,'421 Dynamic','421 Dyn','Sennheiser MD 421-U','421-U'),
    (2056,2071,'7 Dynamic','7 Dyn','Shure SM7','SM7'),
    (2057,2072,'906 Dynamic','906 Dyn','Sennheiser e906','e906'),
    (2058,2073,'30 Dynamic','30 Dyn','Heil Sound PR 30','PR30'),
    (2059,2074,'121 Ribbon','121 Ribn','Royer R-121','R-121'),
    (2060,2075,'160 Ribbon','160 Ribn','Beyerdynamic M 160','M160'),
    (2061,2076,'4038 Ribbon','4038 Ribn','Coles 4038','4038'),
    (2062,2077,'84 Ribbon','84 Ribn','AEA R84','R84'),
    (2063,2078,'414 Cond','414 Cnd','AKG C414 XLS','C414 XLS'),
    (2064,2079,'47 Cond FET','47 Cnd','Neumann U47','U47'),
    (2065,2080,'67 Cond','67 Cnd','Neumann U67','U67'),
    (2146,2151,'88 Dynamic','88 Dyn','Beyerdynamic M88TG','M88TG'),
    (2147,2152,'52 Dynamic','52 Dyn','Shure Beta 52A','52A'),
    (2148,2153,'112 Dynamic','112 Dyn','AKG D112','D112'),
    (2149,2154,'D6 Dynamic','D6 Dyn','Audix D6','D6'),
    (2150,2155,'40 Dynamic','40 Dyn','Heil Sound PR 40','PR40'),
)
GROUPS = ((2054,2085),(2146,2156))
START, SIZE, COUNT = 0x200, 0x19a77, 4243
BASE = START+8+12*COUNT


def need(ok, message):
    if not ok:
        raise ValueError(message)


def decode_stock(b):
    need(len(b)==0xcc3bc and struct.unpack_from('<6I',b)==(0x4023245e,4,0xcc3bc,START,0x116176a,SIZE), 'Entry 4 inconnue')
    need(struct.unpack_from('<2I',b,START)==(COUNT,SIZE), 'Table de chaînes inconnue')
    records=[]
    cursor=0
    for i in range(COUNT):
        off,ident,n=struct.unpack_from('<3I',b,START+8+12*i)
        end=BASE+off+n
        need(off==cursor and end<START+SIZE and b[end]==0,'Chaîne stock invalide')
        name=bytes(b[BASE+off:end])
        need(b'\0' not in name and zlib.crc32(name)==ident,'Identifiant chaîne stock invalide')
        records.append((off,ident,n,name))
        cursor=off+n+1
    need(BASE+cursor==START+SIZE,'Fin table de chaînes invalide')
    return records


def plan(b, mappings, normalize, only=None, menus_only=False):
    """Return rebuilt Entry 4, report rows, matched keys. No layout growth."""
    rec=decode_stock(b)
    replacements={}
    used=set()
    report=[]
    for i,j,old,shortold,_default,shortdefault in MICS:
        need(rec[i][3]==old.encode() and rec[j][3]==shortold.encode(),'Table MIC inattendue')
        m=mappings.get(old)
        if m is None:
            continue
        used.add(old)
        if menus_only or (only is not None and only!=old):
            continue
        full=normalize(m.full)
        # A custom display label must not replace the separate short label.
        short=normalize(m.short) if m.short else shortdefault
        for index,value,kind,orig,maximum in ((i,full,'micro-moderne',old,19),(j,short,'micro-moderne-court',shortold,8)):
            raw=value.encode('ascii')
            need(0<len(raw)<=maximum, f'Micro {old}: {kind} dépasse {maximum} caractères (préciser le nom court dans le CSV)')
            if value!=orig:
                replacements[index]=raw
                report.append((kind,index,f'0x{BASE+rec[index][0]:08X}',orig,value,full,'renomme'))
    out=bytearray(b)
    for lo,hi in GROUPS:
        if not any(lo<=i<hi for i in replacements):
            continue
        start=rec[lo][0]
        end=rec[hi][0]
        pool=bytearray()
        for i in range(lo,hi):
            off,ident,n,old=rec[i]
            name=replacements.get(i,old)
            # Keep original string CRC as identity, as in hardware-validated canary3.
            struct.pack_into('<3I',out,START+8+12*i,start+len(pool),ident,len(name))
            pool.extend(name+b'\0')
        need(len(pool)<=end-start, f'Zone MIC {lo} trop petite ({len(pool)}/{end-start}): réduire les noms courts ou utiliser le patch complet')
        out[BASE+start:BASE+end]=pool.ljust(end-start,b'\0')
    if replacements:
        struct.pack_into('<I',out,16,zlib.crc32(out[START:START+SIZE]))
    return out,report,used
