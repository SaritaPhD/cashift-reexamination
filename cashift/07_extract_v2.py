"""Features v2: one token per event as Sysdig would print it.
token = event code (2..511) for events with a dedicated code;
token = 512 + 2*ppm_syscall_code + direction for generic system calls (event codes 0/1).
Counts are kept in time buckets (seconds from the first event); whole-recording counts are the
sum over buckets. Sysdig-internal events (234 procinfo, 324 container, 354 useradded,
358 groupadded) are counted too, so they can be excluded or studied at analysis time.
usage: extract_v2.py <zip> <index.json> <set-name> <out.npz> <bucket_ms> <n_buckets>"""
import sys, struct, zlib, json, numpy as np, time
from multiprocessing import Pool
ZIP,IDX,NAME,OUT=sys.argv[1:5]; BMS=int(sys.argv[5]); NB=int(sys.argv[6]); V=1536
EV={0x216:2,0x221:4}
def allpos(b,s):
    out=[];i=b.find(s)
    while i>=0: out.append(i); i=b.find(s,i+1)
    return out
def feat(t):
    with open(ZIP,'rb') as fh:
        fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw
    n=len(b); pos=0; tb=np.zeros((NB,V),np.uint16); un=struct.unpack_from; ts0=None; ts=0; ne=0; nat={}
    P1=allpos(b,b'Attack Start'); P2=allpos(b,b'Attack Stop'); i1=i2=0; T1=[];T2=[]; bns=BMS*1_000_000
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        lsz=EV.get(bt); end=pos+bl
        if lsz is not None:
            ts,tid,_l,et,npar=un('<QQIHI',b,pos+10)
            if et!=324:
                if et<2:
                    d=pos+36+npar*lsz; ppm=un('<H',b,d)[0]; tok=512+2*ppm+et
                    if et==0 and npar>1 and ppm not in nat: nat[ppm]=un('<H',b,d+2)[0]
                    if tok>=V: tok=V-2+et
                else: tok=et if et<512 else 511
                if ts0 is None: ts0=ts
                k=(ts-ts0)//bns
                if k<NB and tb[k,tok]<65535: tb[k,tok]+=1
                ne+=1
                while i1<len(P1) and P1[i1]<end:
                    if P1[i1]>=pos: T1.append((ts-ts0)/1e9)
                    i1+=1
                while i2<len(P2) and P2[i2]<end:
                    if P2[i2]>=pos: T2.append((ts-ts0)/1e9)
                    i2+=1
        pos+=bl+(-bl%4)
    f=lambda L: min(L) if L else np.nan
    return int(t[1].split('/')[-1].split('.')[0]),tb,ne,(ts-ts0)/1e9 if ts0 else 0.0,f(T1),f(T2),nat
if __name__=='__main__':
    J=json.load(open(IDX)); names=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]; k=names.index(NAME)
    ts=[t for t in J['index'] if t[0]==k]; t0=time.time()
    with Pool(4) as p: res=p.map(feat,ts,chunksize=2)
    nat={}
    for r in res: nat.update(r[6])
    np.savez_compressed(OUT,ids=np.array([r[0] for r in res]),tb=np.stack([r[1] for r in res]),ne=np.array([r[2] for r in res]),dur=np.array([r[3] for r in res]),
        start=np.array([r[4] for r in res]),stop=np.array([r[5] for r in res]),ppm_native=np.array(sorted(nat.items()),dtype=np.int64).reshape(-1,2))
    print(NAME,len(res),'traces in %.0fs'%(time.time()-t0),flush=True)
