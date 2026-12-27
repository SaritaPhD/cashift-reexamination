"""Fine time resolution for attack recordings: event-type counts in 0.1-second buckets (200 = 20 s),
plus the times of the authors' `logger 'Attack Start'` / `'Attack Stop'` markers (first and last
occurrence of each string, seconds from the first event).
usage: extract4.py <zip> <index.json> <set-name> <out.npz>"""
import sys, struct, zlib, json, numpy as np, time
from multiprocessing import Pool
ZIP,IDX,NAME,OUT=sys.argv[1:5]
EV={0x204:2,0x216:2,0x221:2,0x208:6,0x217:6,0x222:6}; NB=200
def allpos(b,s):
    out=[];i=b.find(s)
    while i>=0: out.append(i); i=b.find(s,i+1)
    return out
def feat(t):
    with open(ZIP,'rb') as fh:
        fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw
    n=len(b); pos=0; tb=np.zeros((NB,512),np.uint16); un=struct.unpack_from; ts0=None; ts=0; ne=0
    P1=allpos(b,b'Attack Start'); P2=allpos(b,b'Attack Stop'); i1=i2=0; T1=[];T2=[]
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        sk=EV.get(bt); end=pos+bl
        if sk is not None:
            ts,tid,_l,et=un('<QQIH',b,pos+8+sk)
            if et<512 and et!=324:
                if ts0 is None: ts0=ts
                k=(ts-ts0)//100_000_000
                if k<NB and tb[k,et]<65535: tb[k,et]+=1
                ne+=1
                while i1<len(P1) and P1[i1]<end:
                    if P1[i1]>=pos: T1.append((ts-ts0)/1e9)
                    i1+=1
                while i2<len(P2) and P2[i2]<end:
                    if P2[i2]>=pos: T2.append((ts-ts0)/1e9)
                    i2+=1
        pos+=bl+(-bl%4)
    f=lambda L,g: g(L) if L else np.nan
    return int(t[1].split('/')[-1].split('.')[0]),tb,ne,(ts-ts0)/1e9 if ts0 else 0.0,f(T1,min),f(T1,max),f(T2,min),f(T2,max),len(T1),len(T2)
if __name__=='__main__':
    J=json.load(open(IDX)); names=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]; k=names.index(NAME)
    ts=[t for t in J['index'] if t[0]==k]; t0=time.time()
    with Pool(4) as p: res=p.map(feat,ts,chunksize=2)
    np.savez_compressed(OUT,ids=np.array([r[0] for r in res]),tb=np.stack([r[1] for r in res]),ne=np.array([r[2] for r in res]),dur=np.array([r[3] for r in res]),
        start_first=np.array([r[4] for r in res]),start_last=np.array([r[5] for r in res]),stop_first=np.array([r[6] for r in res]),stop_last=np.array([r[7] for r in res]),
        n_start=np.array([r[8] for r in res]),n_stop=np.array([r[9] for r in res]))
    print(NAME,len(res),'traces in %.0fs'%(time.time()-t0),flush=True)
