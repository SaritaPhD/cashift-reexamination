"""Per-trace features from stored .scap members of a (possibly truncated) OneDrive zip.
usage: extract2.py <zip> <index.json> <outer-set-name> <out.npz>
Per trace: event-type counts over the whole trace, over the first 2 s, and over the first
20,000 events; per-thread bigram counts (hashed, 4096 bins); n events; n threads; duration."""
import sys, struct, zlib, json, numpy as np, time
from multiprocessing import Pool
ZIP,IDX,NAME,OUT=sys.argv[1:5]
EV={0x204:2,0x216:2,0x221:2,0x208:6,0x217:6,0x222:6}
def feat(t):
    with open(ZIP,'rb') as fh:
        fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw
    n=len(b); pos=0; cnt=np.zeros(512,np.int32); c2=np.zeros(512,np.int32); ck=np.zeros(512,np.int32); bg=np.zeros(4096,np.int32); last={}
    un=struct.unpack_from; ts0=None; ts=0; ne=0; lim=0
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        sk=EV.get(bt)
        if sk is not None:
            ts,tid,_l,et=un('<QQIH',b,pos+8+sk)
            if et<512 and et!=324:               # 324 = capture-start container metadata, timestamp-less
                if ts0 is None: ts0=ts; lim=ts0+2_000_000_000
                cnt[et]+=1
                if ts<=lim: c2[et]+=1
                if ne<20000: ck[et]+=1
                p=last.get(tid)
                if p is not None: bg[(p*521+et)&4095]+=1
                last[tid]=et; ne+=1
        pos+=bl+(-bl%4)
    return int(t[1].split('/')[-1].split('.')[0]),cnt,c2,ck,bg,ne,len(last),(ts-ts0)/1e9 if ts0 else 0.0
if __name__=='__main__':
    J=json.load(open(IDX)); names=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]; k=names.index(NAME)
    ts=[t for t in J['index'] if t[0]==k]; t0=time.time()
    with Pool(4) as p: res=p.map(feat,ts,chunksize=4)
    np.savez_compressed(OUT,ids=np.array([r[0] for r in res]),cnt=np.stack([r[1] for r in res]),c2=np.stack([r[2] for r in res]),ck=np.stack([r[3] for r in res]),
        bg=np.stack([r[4] for r in res]),ne=np.array([r[5] for r in res]),nthr=np.array([r[6] for r in res]),dur=np.array([r[7] for r in res]))
    print(NAME,len(res),'traces in %.0fs'%(time.time()-t0),flush=True)
