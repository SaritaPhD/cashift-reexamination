"""Export compact event sequences for Colab (items 2 and 3).
Per recording: event code (uint16), time since first event in ms (uint16, capped 65,535),
thread index within the recording (uint16). One .npz per set with all recordings concatenated.
usage: export_sequences.py <zip> <index.json> <set-name> <out.npz> <which>
   which = 'all' | 'first:N' | 'last:N' | 'first:N,last:M'   (recordings ordered by file number)"""
import sys, struct, zlib, json, numpy as np, time
from multiprocessing import Pool
ZIP,IDX,NAME,OUT,WHICH=sys.argv[1:6]
EV={0x204:2,0x216:2,0x221:2,0x208:6,0x217:6,0x222:6}
def seq(t):
    with open(ZIP,'rb') as fh:
        fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw
    n=len(b); pos=0; un=struct.unpack_from; ts0=None; C=[];M=[];T=[]; tmap={}
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        sk=EV.get(bt)
        if sk is not None:
            ts,tid,_l,et=un('<QQIH',b,pos+8+sk)
            if et!=324:
                if ts0 is None: ts0=ts
                C.append(et); M.append(min((ts-ts0)//1_000_000,65535)); T.append(tmap.setdefault(tid,len(tmap)) & 0xFFFF)
        pos+=bl+(-bl%4)
    return int(t[1].split('/')[-1].split('.')[0]),np.array(C,np.uint16),np.array(M,np.uint16),np.array(T,np.uint16)
if __name__=='__main__':
    J=json.load(open(IDX)); names=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]; k=names.index(NAME)
    ts=sorted([t for t in J['index'] if t[0]==k],key=lambda t:int(t[1].split('/')[-1].split('.')[0]))
    if WHICH!='all':
        keep=[]
        for part in WHICH.split(','):
            a,b=part.split(':'); b=int(b); keep+= ts[:b] if a=='first' else ts[-b:]
        ts=keep
    t0=time.time()
    with Pool(4) as p: res=p.map(seq,ts,chunksize=2)
    off=np.cumsum([0]+[len(r[1]) for r in res]).astype(np.int64)
    np.savez_compressed(OUT,ids=np.array([r[0] for r in res]),offsets=off,code=np.concatenate([r[1] for r in res]),ms=np.concatenate([r[2] for r in res]),thread=np.concatenate([r[3] for r in res]))
    print(NAME,WHICH,len(res),'recordings,',int(off[-1]),'events, %.0fs'%(time.time()-t0),flush=True)
