#!/usr/bin/env python3
"""HxRenameLT 1.2.1 — Python 3.9+, Helix LT 3.80.0 uniquement."""
import argparse
import array
import collections
import csv
import hashlib
import io
import itertools
import pathlib
import struct
import sys
import unicodedata
import zlib
from dataclasses import dataclass

import modern_mics

VERSION = '1.2.1 (Python)'
STOCK_MD5 = '7505704bd858864e38147e776b3cb7b2'
SIZE, APP_SIZE = 0x56182e8, 0x178008
TABLE_PTR, LIST_PTR, LIST_CNT = 0x280e0824, 0x2813abb8, 0x2813ace8
MODEL_COUNT, LIST_SLOTS = 823, 76
TAB1_PTRS = (0x2813B708, 0x2813B754, 0x2813B76C, 0x2813B860, 0x2813B918)
TAB1_END_PTR = 0x2813B750
MIC1, MIC2 = 0xae524, 0x13f658
STOCK_MICS = ('57 Dynamic','409 Dynamic','421 Dynamic','30 Dynamic','20 Dynamic',
              '121 Ribbon','160 Ribbon','4038 Ribbon','414 Cond','84 Cond','67 Cond',
              '87 Cond','47 Cond','112 Dynamic','12 Dynamic','7 Dynamic')
ALIASES = {'2x12 Mandarin30':'2x12 Mandarin 30', '4x12 Greenback25':'4x12 Greenback 25',
           '4x12 Blackback30':'4x12 Blackback 30', 'GrammaticoLG Jmp':'GrammaticoLG Jump',
           '4x12 Greenback20':'4x12 Greenback 20', 'US Dripman Nrm':'US Dripman Norm',
           '4x12 Greenback30':'4x12 Greenback 30'}
BASE = pathlib.Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise ValueError(message)


def be(b, p): return struct.unpack_from('>I', b, p)[0]
def le(b, p): return struct.unpack_from('<I', b, p)[0]
def putbe(b, p, v): struct.pack_into('>I', b, p, v)
def putle(b, p, v): struct.pack_into('<I', b, p, v)
def md5(b): return hashlib.md5(b).digest()
def crc(b, p=0, n=None): return zlib.crc32(memoryview(b)[p:] if n is None else memoryview(b)[p:p+n])
def addr(n): return f'0x{n:08X}'


def words(b, endian):
    a = array.array('I')
    require(a.itemsize == 4 and len(b) % 4 == 0, 'Mots 32 bits invalides')
    a.frombytes(b)
    if sys.byteorder != endian:
        a.byteswap()
    return a


def swap4(b):
    a = array.array('I')
    require(a.itemsize == 4 and len(b) % 4 == 0, 'Mots 32 bits invalides')
    a.frombytes(b)
    a.byteswap()
    return a.tobytes()


def label(b, p, n):
    raw = bytes(b[p:p+n])
    require(len(raw) == n, f'Champ hors image : {addr(p)}')
    name, _, pad = raw.partition(b'\0')
    require(not any(pad), f'Champ texte non rembourré : {addr(p)}')
    require(all(32 <= c < 127 for c in name), f'Champ non ASCII : {addr(p)}')
    return name.decode('ascii')


@dataclass(frozen=True)
class Entry:
    index: int
    off: int
    p: int
    n: int


class Firmware:
    def __init__(self, raw):
        require(len(raw) >= 104 and raw[:4] == b'FORM' and raw[8:12] == b'L6FF', 'Pas un HXF L6FF')
        require(be(raw,4) == len(raw)-8 and raw[12:16] == b'HEAD' and be(raw,16)==52
                and raw[72:76]==b'dinf' and be(raw,76)==16 and raw[96:100]==b'data'
                and be(raw,100)==len(raw)-104, 'Structure HXF LT inattendue')
        require(be(raw,36)==SIZE and be(raw,92)==SIZE, 'Taille décompressée inattendue')
        require(raw[20:36] == bytes.fromhex('00010000020101000021000400000001')
                and raw[56:72] == bytes(16) and raw[80:92] == bytes.fromhex('000000000201010000000000'),
                'En-tête produit Helix LT inattendu')
        self.prefix = bytes(raw[:104])
        z = zlib.decompressobj()
        self.data = bytearray(z.decompress(memoryview(raw)[104:], SIZE+1))
        require(len(self.data)==SIZE and z.eof and not z.unused_data and not z.unconsumed_tail,
                'Taille/fin zlib invalide')
        require(md5(self.data)==raw[40:56], 'MD5 L6IA invalide')
        d = self.data
        require(d[:4]==b'L6IA' and be(d,20)==16, 'Archive inattendue')
        self.entries = []
        o = 24
        for i in range(16):
            require(o <= len(d)-548 and be(d,o)==i and be(d,o+4)==0x03800000
                    and be(d,o+36)==0x56112603, f'Entrée invalide {i}')
            n, p = 4*be(d,o+16)-512, o+548
            require(4<=n<=len(d)-p and be(d,o+48)==n, f'Taille entrée {i}')
            self.entries.append(Entry(i,o,p,n))
            o = p+n
        require(o==len(d), 'Fin archive invalide')
        require([be(d,e.off+8) for e in self.entries] == [2,3]+[6]*14, 'Types des entrées LT inattendus')

    def decoded(self, e):
        return swap4(memoryview(self.data)[e.p:e.p+e.n])

    def sums(self, e):
        a = words(memoryview(self.data)[e.off+36:e.p+e.n], 'big')
        return sum(a)&0xffffffff, sum(itertools.accumulate(a))&0xffffffff

    def verify(self):
        for e in self.entries:
            require(self.sums(e)==(be(self.data,e.off+20),be(self.data,e.off+24)), f'Fletcher entrée {e.index}')
            b = self.decoded(e)
            require(crc(b)==be(self.data,e.off+44), f'CRC entrée {e.index}')
            m = le(b,0)
            if m==0x230b0c5e:
                n=le(b,4)
                require(52<=n<=len(b) and crc(b,52,n-52)==le(b,8), f'CRC image {e.index}')
            elif m==0x4023245e:
                p,n=le(b,12),le(b,20)
                require(0<p<=len(b)-n and le(b,8)==len(b) and crc(b,p,n)==le(b,16), f'CRC base {e.index}')
            elif m==0x28267e5e:
                require(4*le(b,20)==len(b), f'Taille graphes {e.index}')

    def unchanged_digest(self, exclude=()):
        h=hashlib.sha256()
        for e in self.entries[1:]:
            if e.index not in exclude:
                h.update(memoryview(self.data)[e.off:e.p+e.n])
        return h.digest()

    def update_app(self, b):
        e=self.entries[0]
        require(len(b)==e.n and le(b,4)==len(b), 'Taille application modifiée')
        putle(b,8,crc(b,52,len(b)-52))
        putbe(self.data,e.off+44,crc(b))
        self.data[e.p:e.p+e.n]=swap4(b)
        a,c=self.sums(e)
        putbe(self.data,e.off+20,a)
        putbe(self.data,e.off+24,c)

    def update_modern_mic(self):
        e=self.entries[4]
        b=bytearray(self.decoded(e))
        original=bytes(b)
        p=0x1201c
        old,new=b'57 Dynamic',b'Shure SM57'
        require(e.n==0xcc3bc and le(b,0)==0x4023245e and le(b,8)==e.n,
                'Base des descripteurs inattendue')
        start,n=le(b,12),le(b,20)
        require((start,n)==(0x200,0x19a77) and start<=p<p+len(old)<start+n,
                'Zone texte des descripteurs inattendue')
        require(b[p-4:p+len(old)+13]==b'Mic\0' + old + b'\0' + b'421 Dynamic\0'
                and b.count(old+b'\0')==1 and len(old)==len(new), 'Libelle micro moderne inattendu')
        b[p:p+len(old)]=new
        putle(b,16,crc(b,start,n))
        require(b[:16]==original[:16] and b[20:p]==original[20:p]
                and b[p+len(old):]==original[p+len(old):], 'Modification hors champ Entry 4')
        putbe(self.data,e.off+44,crc(b))
        self.data[e.p:e.p+e.n]=swap4(b)
        a,c=self.sums(e)
        putbe(self.data,e.off+20,a)
        putbe(self.data,e.off+24,c)
        return bytes(b)

    def update_modern(self, b):
        e=self.entries[4]
        require(len(b)==e.n and le(b,8)==e.n,'Taille Entry 4 modifiée')
        require(crc(b,le(b,12),le(b,20))==le(b,16),'CRC interne Entry 4')
        putbe(self.data,e.off+44,crc(b))
        self.data[e.p:e.p+e.n]=swap4(b)
        a,c=self.sums(e)
        putbe(self.data,e.off+20,a)
        putbe(self.data,e.off+24,c)

    def pack(self, level):
        c=zlib.compress(self.data,level)
        raw=bytearray(self.prefix)
        putbe(raw,4,104+len(c)-8)
        putbe(raw,36,len(self.data))
        raw[40:56]=md5(self.data)
        putbe(raw,92,len(self.data))
        putbe(raw,100,len(c))
        raw.extend(c)
        return raw


class Image:
    def __init__(self,b):
        self.b=b
        require(len(b)==APP_SIZE and le(b,0)==0x230b0c5e and le(b,4)==len(b)
                and le(b,16)==4, 'Application LT inconnue')
        p=52
        self.segs=[]
        for _ in range(4):
            n,va,nxt=struct.unpack_from('<III',b,p)
            require(nxt==p+12+n and nxt<=len(b),'Segment invalide')
            self.segs.append((p+12,n,va))
            p=nxt
        require(p==len(b),'Fin segments invalide')

    def fo(self,va,n):
        for p,size,base in self.segs:
            if 0<=va-base<=size-n:
                return p+va-base
        raise ValueError(f'Adresse hors image {addr(va)}')

    def read(self,va): return le(self.b,self.fo(va,4))


@dataclass(frozen=True)
class Slot:
    table: str
    id: int
    p: int
    n: int
    old: str


class Tables:
    def __init__(self,im,stock=True):
        b=im.b
        base=im.fo(im.read(TABLE_PTR),MODEL_COUNT*44)
        require(base==0xf4b30,'Table 2 inconnue')
        self.short_names,self.browser,self.mics=[],[],[]
        self.browser_names={}
        ids=set()
        for i in range(MODEL_COUNT):
            p=base+44*i
            id=le(b,p)
            require(id not in ids,'ID modèle double')
            ids.add(id)
            self.short_names.append(Slot('court',id,p+4,16,label(b,p+4,16)))
        # Table 1: identifiants de modèles, preset ID et coût DSP (12 octets).
        va = im.read(TAB1_PTRS[0])
        require(va == 0x2813BBA4 and all(im.read(a)==va for a in TAB1_PTRS)
                and im.read(TAB1_END_PTR)==va+12*MODEL_COUNT, 'Pointeurs Table 1 invalides')
        tab1 = im.fo(va,12*MODEL_COUNT)
        ids1 = [le(b,tab1+12*i) for i in range(MODEL_COUNT)]
        require(len(set(ids1))==MODEL_COUNT and set(ids1)==ids, 'Identifiants Tables 1/2 divergents')
        offsets=set()
        for i in range(LIST_SLOTS):
            lp,n=im.read(LIST_PTR+i*4),im.read(LIST_CNT+i*4)
            require(n<1000,'Nombre modèles invalide')
            if not lp or not n:
                require(lp==n==0,'Liste incohérente')
                continue
            p=im.fo(lp,n*48)
            for j in range(n):
                q=p+j*48
                id=le(b,q+4)
                require(id in ids and q not in offsets,'ID/offset liste invalide')
                offsets.add(q)
                old=label(b,q+14,26)
                require(self.browser_names.setdefault(id,old)==old,f'Noms multiples ID {id}')
                self.browser.append(Slot(f'menu-{i}',id,q+14,26,old))
        require(len(self.browser)==1056 and len(self.browser_names)==793,'Nombre de modèles inattendu')
        for i,expected in enumerate(STOCK_MICS):
            p,q=MIC1+i*20,MIC2+i*24
            a,c=label(b,p,20),label(b,q,20)
            require(a==c and (not stock or a==expected),f'Table micros invalide {i}')
            id=le(b,q-4)
            self.mics.extend((Slot('micro-1',id,p,20,a),Slot('micro-2',id,q,20,c)))


@dataclass(frozen=True)
class Mapping:
    full: str
    short: str = ''


def read_csv(path):
    m={}
    with path.open(encoding='utf-8-sig',newline='') as f:
        for no,line in enumerate(f,1):
            line=line.replace('\ufeff','').rstrip('\r\n')
            if not line.strip() or line.startswith('#'): continue
            s=[x.strip() for x in line.split(';')]
            require(2<=len(s)<=3 and s[0] and s[1],f'CSV {path}:{no}')
            v=Mapping(s[1],s[2] if len(s)==3 else '')
            if m.setdefault(s[0],v)!=v:
                print(f'CSV doublon (première valeur conservée) : {s[0]}',file=sys.stderr)
    return m


def key(m,name,aliases=False):
    if name in m: return name
    k=ALIASES.get(name) if aliases else None
    return k if k in m else None


def ascii_name(s):
    s=''.join(c for c in unicodedata.normalize('NFD',s) if not unicodedata.category(c).startswith('M'))
    s=s.translate(str.maketrans({'®':'','™':'','’':"'",'–':'-','—':'-'})).strip()
    require(bool(s) and all(32<=ord(c)<127 and c!=';' for c in s),f'Texte non ASCII, vide ou séparateur : {s!r}')
    return s


class Plan:
    def __init__(self,b):
        self.original=b
        self.modified=bytearray(b)
        self.allowed=bytearray(len(b))
        self.report=[]
        self.cat_used,self.mic_used=set(),set()
        self.counts=collections.Counter()

    def row(self,s,m,selected=True,short_menu=False):
        result,status,full=s.old,'sans_correspondance',''
        if m is not None:
            full=m.full
            want=ascii_name(m.short if (s.table=='court' or short_menu) and m.short else m.full)
            maximum=16 if s.table=='court' or short_menu else s.n-1
            result=want[:maximum].rstrip()
            status='identique' if result==s.old else 'tronque' if len(want)>maximum else 'renomme'
            if not selected:
                result,status=s.old,'hors_selection'
            elif result!=s.old:
                require(not any(self.allowed[s.p:s.p+s.n]),'Chevauchement champ')
                self.allowed[s.p:s.p+s.n]=b'\1'*s.n
                self.modified[s.p:s.p+s.n]=result.encode('ascii').ljust(s.n,b'\0')
                self.counts['menu' if s.table.startswith('menu') else s.table]+=1
        self.report.append((s.table,s.id,addr(s.p),s.old,result,full,status))

    def assert_diff(self):
        require(all(a==b or allowed for a,b,allowed in zip(self.original,self.modified,self.allowed)), 'Octet modifié hors champs')

    def collisions(self):
        """Nouvelles collisions de libellés, sans confondre doublons stock et variantes mono/stéréo."""
        groups=collections.defaultdict(list)
        for i,(table,id,off,old,new,full,status) in enumerate(self.report):
            groups[(table,new.casefold())].append(i)
        warnings=[]
        for (table,name),indices in groups.items():
            rows=[self.report[i] for i in indices]
            if len({r[3].casefold() for r in rows})<2 or not any(r[3]!=r[4] for r in rows):
                continue
            warnings.append((table,rows[0][4],sorted({r[3] for r in rows})))
            for i in indices:
                r=self.report[i]
                self.report[i]=(*r[:-1],r[-1]+'+collision')
        return warnings

    def report_bytes(self):
        out=io.StringIO(newline='')
        w=csv.writer(out,delimiter=';',lineterminator='\n')
        w.writerow(('table','id','offset','ancien','nouveau','nom_complet','statut'))
        w.writerows(self.report)
        return out.getvalue().encode('utf-8')


def make_plan(im,t,cat,mic,only=None,menus_only=False):
    p=Plan(im.b)
    for s in t.short_names:
        source=t.browser_names.get(s.id,s.old)
        k=key(cat,source,True)
        if k is not None: p.cat_used.add(k)
        p.row(s,cat.get(k),not menus_only and (only is None or only in (source,k)))
    for s in t.browser:
        k=key(cat,s.old,True)
        if k is not None: p.cat_used.add(k)
        p.row(s,cat.get(k),only is None or only in (s.old,k),short_menu=True)
    for s in t.mics:
        k=key(mic,s.old)
        if k is not None: p.mic_used.add(k)
        p.row(s,mic.get(k),not menus_only and (only is None or only==s.old))
    p.assert_diff()
    return p


def canary_plan(im,t):
    p=Plan(im.b)
    hits=[s for s in t.browser if s.id==1515]
    require(len(hits)==1 and hits[0].old=='Xenomorph Fuzz','Canary inattendu')
    p.row(hits[0],Mapping('Xeno LT TEST'))
    p.assert_diff()
    return p


def canary2_plan(im,t):
    """Test matériel 2 : cinq libellés, uniquement les variantes stock prévues."""
    p=Plan(im.b)
    models={
        'Minotaur': ({628,2702}, Mapping('Klon Centaur','Klon Centaur')),
        'Brit 2204': ({3476,3478}, Mapping('Marshall JCM-800','Marshall JCM-800')),
        '4x12 Cali V30': ({2109,3209,3250}, Mapping('Mesa Boogie 4x12 V30','Mesa 4x12 V30')),
    }
    for name,(ids,mapping) in models.items():
        require({i for i,n in t.browser_names.items() if n==name}==ids,
                f'Identifiants inattendus : {name}')
    require([s.id for s in t.browser if s.id==1515 and s.old=='Xenomorph Fuzz']==[1515],
            'Canary Xenomorph inattendu')
    require(len([s for s in t.mics if s.old=='57 Dynamic' and s.id==3164])==2,
            'Canary micro inattendu')
    for s in t.short_names+t.browser:
        name=t.browser_names.get(s.id,s.old)
        mapping=models[name][1] if name in models and s.id in models[name][0] else None
        if s.table.startswith('menu-') and s.id==1515:
            mapping=Mapping('Xeno LT TEST')
        p.row(s,mapping)
    for s in t.mics:
        p.row(s,Mapping('Shure SM57') if s.id==3164 and s.old=='57 Dynamic' else None)
    require(p.counts=={'court':7,'menu':11,'micro-1':1,'micro-2':1},
            f'Nombre de champs inattendu : {dict(p.counts)}')
    p.assert_diff()
    return p


def write_new(path,b):
    with path.open('xb') as f: f.write(b)


def write_pair(dest,result,rp,report):
    # Ne jamais écraser une sortie ; retirer uniquement nos propres fichiers si échec.
    created=[]
    try:
        for path,data in ((rp,report),(dest,result)):
            with path.open('xb') as f:
                created.append(path)
                f.write(data)
    except (OSError,KeyboardInterrupt):
        for path in created:
            path.unlink(missing_ok=True)
        raise


def parser():
    p=argparse.ArgumentParser(description='HxRenameLT — renommage expérimental du Helix LT 3.80.0 uniquement.')
    p.add_argument('--version',action='version',version=VERSION)
    sub=p.add_subparsers(dest='cmd',required=True)
    for cmd,help in [('verify','Vérifier le firmware'),('roundtrip','Vérifier la reconstruction bit à bit de l’original'),('locate','Rechercher un libellé dans les 16 entrées'),('extract','Extraire les 16 entrées'),('analyze','Simuler les renommages'),('patch','Générer le firmware renommé'),('canary','Générer un firmware de test (un seul libellé)'),('canary2','Générer le deuxième firmware de test (cinq modèles)'),('canary3','Canary2 + micro des cabs modernes')]:
        s=sub.add_parser(cmd,help=help)
        s.add_argument('source',type=pathlib.Path,help='Firmware HXF')
        if cmd=='locate': s.add_argument('name',help='Libellé ASCII exact à rechercher')
        elif cmd not in ('verify','roundtrip'): s.add_argument('dest',type=pathlib.Path,help='Nouvelle sortie (jamais écrasée)')
        if cmd in ('analyze','patch'):
            s.add_argument('--catalog',type=pathlib.Path,default=BASE/'txt/trad_catalog.csv')
            s.add_argument('--controls',type=pathlib.Path,default=BASE/'txt/trad_controls.csv')
            s.add_argument('--only',help='Ancien nom exact (ou alias du CSV)')
            s.add_argument('--menus-only',action='store_true')
    return p


def run(a):
    raw=a.source.read_bytes()
    digest=md5(raw).hex()
    print('MD5 entrée :',digest,flush=True)
    if a.cmd not in ('verify','locate'):
        require(digest==STOCK_MD5,'Seul le firmware ORIGINAL Helix LT 3.80.0 est accepté')
        if a.cmd!='roundtrip': require(not a.dest.exists(),f'Sortie existe déjà : {a.dest}')
    fw=Firmware(raw)
    if a.cmd=='roundtrip':
        fw.verify()
        result=fw.pack(9)
        require(result==raw, f'Roundtrip non identique (zlib {zlib.ZLIB_RUNTIME_VERSION}, MD5 {md5(result).hex()})')
        print('Roundtrip bit à bit OK :',digest)
        return
    del raw
    fw.verify()
    print('Intégrité : 16 entrées OK (CRC32 / Fletcher / MD5)',flush=True)
    im=Image(fw.decoded(fw.entries[0]))
    t=Tables(im,stock=digest==STOCK_MD5)
    print(f'Tables : {len(t.short_names)} courts, {len(t.browser)} menus, {len(t.mics)} champs micros')
    if a.cmd=='verify': return
    if a.cmd=='locate':
        needle=a.name.encode('ascii')
        require(bool(needle),'Libellé vide')
        slots={s.p:s.table for s in t.short_names+t.browser+t.mics}
        for e in fw.entries:
            b=fw.decoded(e)
            start=0
            while (p:=b.find(needle,start))!=-1:
                kind=slots.get(p,'autre occurrence') if e.index==0 else 'hors application principale'
                print(f'Entry {e.index:02d} {addr(p)} {kind}')
                start=p+1
        return
    if a.cmd=='extract':
        a.dest.mkdir()
        for e in fw.entries: write_new(a.dest/f'entry{e.index:02d}.sw4.bin',fw.decoded(e))
        print('Extraction :',a.dest)
        return
    modern=None
    if a.cmd=='canary':
        p=canary_plan(im,t)
    elif a.cmd in ('canary2','canary3'):
        p=canary2_plan(im,t)
        if a.cmd=='canary3':
            p.report.append(('entry4-micro-moderne','',addr(0x1201c),'57 Dynamic','Shure SM57','Shure SM57','renomme'))
            print('Entry 4 : un champ de 10 octets, longueur inchangée')
    else:
        cat,mic=read_csv(a.catalog),read_csv(a.controls)
        p=make_plan(im,t,cat,mic,a.only,a.menus_only)
        stock4=fw.decoded(fw.entries[4])
        candidate,rows,used=modern_mics.plan(stock4,mic,ascii_name,a.only,a.menus_only)
        p.report.extend(rows)
        p.mic_used.update(used)
        for row in rows:
            p.counts[row[0]]+=1
        if rows:
            require(candidate!=stock4,'Entry 4 sans modification')
            modern=candidate
        print(f'Micros modernes : {len(rows)} champs modifiés ; aucune croissance de la base')
        for title,used,m in [('catalogue',p.cat_used,cat),('micros',p.mic_used,mic)]:
            print(f'Correspondances {title} : {len(used)}/{len(m)} ; non retrouvées : {sorted(m.keys()-used)}')
    print('Champs modifiés :',dict(p.counts),'; octets autorisés Entry 0 :',sum(p.allowed),flush=True)
    warnings=p.collisions()
    for table,name,old in warnings:
        print(f'ATTENTION collision {table}: {name!r} <- {old}',file=sys.stderr)
    print(f'Collisions nouvelles : {len(warnings)}',flush=True)
    report=p.report_bytes()
    if a.cmd=='analyze':
        write_new(a.dest,report)
        print('Rapport :',a.dest)
        return
    require(any(p.allowed) or modern is not None,'Aucune modification ; aucun firmware généré')
    rp=pathlib.Path(str(a.dest)+'.csv')
    require(not rp.exists(),f'Rapport existe déjà : {rp}')
    exclude=(4,) if a.cmd=='canary3' or modern is not None else ()
    unchanged=fw.unchanged_digest(exclude)
    fw.update_app(p.modified)
    if a.cmd=='canary3':
        modern=fw.update_modern_mic()
    elif modern is not None:
        fw.update_modern(modern)
    # Le CRC interne de l'application est le seul champ non textuel modifié dans celle-ci.
    require(all(x==y or allowed or 8<=i<12 for i,(x,y,allowed) in enumerate(zip(p.original,p.modified,p.allowed))), 'Modification non autorisée après CRC')
    # Les entrées stock ont déjà été vérifiées. Une seconde vérification
    # complète après recompression couvre aussi la mise à jour des sommes.
    result=fw.pack(9)
    check=Firmware(result)
    check.verify()
    require(fw.data==check.data,'Relecture HXF différente')
    require(unchanged==check.unchanged_digest(exclude),'Entrées non ciblées modifiées')
    if modern is not None:
        require(modern==check.decoded(check.entries[4]),'Entry 4 relue différente')
    require(p.modified==check.decoded(check.entries[0]),'Application relue différente')
    Tables(Image(check.decoded(check.entries[0])),stock=False)
    write_pair(a.dest,result,rp,report)
    print(f'Sortie : {a.dest}\nMD5 : {md5(result).hex()}\nRapport : {rp}\nVérification hors matériel OK. Firmware expérimental, non validé sur pédalier.')


def main():
    try:
        run(parser().parse_args())
    except (OSError,ValueError,struct.error,zlib.error) as e:
        print('ERREUR :',e,file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('Interrompu.',file=sys.stderr)
        return 130
    return 0


if __name__=='__main__':
    sys.exit(main())
