"""Supplement to colab_data: for every generic system-call event (event code 0 or 1) in the exported
sequences, the ppm system-call code, in order. Lets the notebook turn codes into the names Sysdig prints.
usage: export_generic.py <zip> <index.json> <set-name> <out.npz> <which>   (same <which> as the main export)"""
import sys, struct, zlib, json, numpy as np
from multiprocessing import Pool
ZIP,IDX,NAME,OUT,WHICH=sys.argv[1:6]; EV={0x216:2,0x221:4}
def seq(t):
    with open(ZIP,'rb') as fh:
        fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw
    n=len(b); pos=0; un=struct.unpack_from; G=[]; ne=0
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        lsz=EV.get(bt)
        if lsz is not None:
            et,npar=un('<HI',b,pos+30)
            if et!=324:
                ne+=1
                if et<2: G.append(un('<H',b,pos+36+npar*lsz)[0])
        pos+=bl+(-bl%4)
    return int(t[1].split('/')[-1].split('.')[0]),np.array(G,np.uint16),ne
if __name__=='__main__':
    J=json.load(open(IDX)); names=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]; k=names.index(NAME)
    ts=sorted([t for t in J['index'] if t[0]==k],key=lambda t:int(t[1].split('/')[-1].split('.')[0]))
    if WHICH!='all':
        keep=[]
        for part in WHICH.split(','):
            a,b=part.split(':'); b=int(b); keep+= ts[:b] if a=='first' else ts[-b:]
        ts=keep
    with Pool(4) as p: res=p.map(seq,ts,chunksize=2)
    off=np.cumsum([0]+[len(r[1]) for r in res]).astype(np.int64)
    np.savez_compressed(OUT,ids=np.array([r[0] for r in res]),offsets=off,ppm=np.concatenate([r[1] for r in res]),n_events=np.array([r[2] for r in res]))
    print(NAME,len(res),'recordings,',int(off[-1]),'generic events',flush=True)
