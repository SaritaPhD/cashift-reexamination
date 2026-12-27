"""Argument channel: for every 0.4 s window (PRE / MARKER / ATTACK, 0.3 s margins around the authors'
markers) of every attack recording, the set of normalised printable strings found in event arguments
(file paths, command lines, host names, log lines). Digits and long hex runs are collapsed.
usage: extract_args.py <Attacks.zip> <idx_attacks.json> <set> <out.pkl>"""
import sys, struct, zlib, json, re, pickle, zlib as _z
from multiprocessing import Pool
ZIP,IDX,NAME,OUT=sys.argv[1:5]
STR=re.compile(rb'[\x20-\x7e]{5,}'); HEX=re.compile(rb'[0-9a-fA-F]{6,}'); NUM=re.compile(rb'\d+')
SKIP=(324,234,354,358)
def norm(s): return NUM.sub(b'#',HEX.sub(b'#',s))[:48]
def rec(t):
    with open(ZIP,'rb') as fh: fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw; n=len(b); pos=0; un=struct.unpack_from; ts0=None
    p1=b.find(b'Attack Start'); p2=b.find(b'Attack Stop'); t1=t2=None; ev=[]; last=0.0
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        if bt in (0x216,0x221):
            ts,tid,_l,et,npar=un('<QQIHI',b,pos+10)
            if et not in SKIP:
                if ts0 is None: ts0=ts
                tt=(ts-ts0)/1e9; last=tt
                if p1>=0 and pos<=p1<pos+bl and t1 is None: t1=tt
                if p2>=0 and pos<=p2<pos+bl and t2 is None: t2=tt
                ev.append((tt,pos+36,pos+bl))
        pos+=bl+(-bl%4)
    if t1 is None: return int(t[1].split('/')[-1].split('.')[0]),[]
    end=t2 if t2 is not None else last-0.5; W=0.4; wins={}
    def key(tt):
        if 0.3<=tt<t1-0.3:
            k=int((tt-0.3)/W); return ('pre',k) if 0.3+(k+1)*W<=t1-0.3 else None
        if t1-0.2<=tt<t1+0.2: return ('mk',0)
        if t1+0.3<=tt<end-0.3:
            k=int((tt-t1-0.3)/W); return ('att',k) if t1+0.3+(k+1)*W<=end-0.3 else None
        return None
    for tt,a,e in ev:
        k=key(tt)
        if k is None: continue
        s=wins.setdefault(k,set())
        for m in STR.findall(b[a:e]): s.add(_z.crc32(norm(m)))
    return int(t[1].split('/')[-1].split('.')[0]),[(k[0],k[1],frozenset(v)) for k,v in sorted(wins.items())]
if __name__=='__main__':
    J=json.load(open(IDX)); names=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]; k=names.index(NAME)
    ts=[t for t in J['index'] if t[0]==k]
    with Pool(4) as p: res=p.map(rec,ts,chunksize=2)
    pickle.dump(sorted(res),open(OUT,'wb')); print(NAME,len(res),'recordings',flush=True)
