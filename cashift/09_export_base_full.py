"""Export every Base normal recording as token sequences for the GPU notebook of step 9.
Token = event code for events with a dedicated code, 512 + 2*ppm + direction for generic system
calls; the four Sysdig-internal event types are dropped (the same tokens as cashift_colab_lib).
Written in parts of 250 recordings: colab_data_full/base_part<k>.npz (ids, offsets, tok uint16).
Resumable: run until it prints DONE.   usage: 09_export_base_full.py [seconds]"""
import sys, os, struct, zlib, json, time, numpy as np
from multiprocessing import Pool
ZIP=os.path.expandvars('$HOME/mnt/paper_2_idea/Normal.zip'); J=json.load(open('indexes/idx_normal.json')); NAME='wordpress-6-containerd-runc'
OUT=os.path.expandvars('$HOME/mnt/paper_2_idea/colab_data_full'); os.makedirs(OUT,exist_ok=True); BUDGET=float(sys.argv[1]) if len(sys.argv)>1 else 140
def seq(t):
    with open(ZIP,'rb') as fh: fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw; n=len(b); pos=0; un=struct.unpack_from; T=[]
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        lsz=2 if bt==0x216 else 4 if bt==0x221 else None
        if lsz is not None:
            et,npar=un('<HI',b,pos+30)
            if et not in (234,324,354,358): T.append(512+2*un('<H',b,pos+36+npar*lsz)[0]+et if et<2 else et)
        pos+=bl+(-bl%4)
    return int(t[1].split('/')[-1].split('.')[0]),np.array(T,np.uint16)
if __name__=='__main__':
    names=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]; k=names.index(NAME)
    ts=sorted([t for t in J['index'] if t[0]==k],key=lambda t:int(t[1].split('/')[-1].split('.')[0])); t0=time.time(); parts=[ts[i:i+250] for i in range(0,len(ts),250)]
    for i,part in enumerate(parts):
        f=os.path.join(OUT,'base_part%d.npz'%i)
        if os.path.exists(f): continue
        if time.time()-t0>BUDGET: print('stopped before part',i,'of',len(parts)); sys.exit()
        with Pool(4) as p: res=p.map(seq,part,chunksize=4)
        off=np.cumsum([0]+[len(r[1]) for r in res]).astype(np.int64)
        np.savez_compressed(f,ids=np.array([r[0] for r in res]),offsets=off,tok=np.concatenate([r[1] for r in res])); print('part',i,len(res),'recordings',int(off[-1]),'events, %.0f s'%(time.time()-t0),flush=True)
    print('DONE',len(ts),'recordings in',len(parts),'parts')
