"""A sequence detector inside the attack recordings (evaluation C with STIDE instead of PCA).

Thread-aware n-grams of seven enter events. For each attack set, five folds of recordings: the
n-grams of the pre-attack part of the training recordings form the normal set; a 0.2 s window is
scored by its number of unseen n-grams and, as a variant that does not grow with the amount of
activity, by the share of unseen n-grams among the n-grams of the window. Recording-level AUC as in 62_recording_level.py (one
pre-attack and one attack unit per recording, the highest of the same number of window scores;
attack windows from 0.5 s after the start marker to 0.1 s before the stop marker). The 0.2 s window
that contains the start marker is scored as a positive control.
usage: 65_stide_within.py <set> [<set> ...]   then   65_stide_within.py --summary"""
import sys, os, struct, zlib, json, pickle, time, numpy as np
from multiprocessing import Pool
ZIP=os.path.expandvars('$HOME/mnt/paper_2_idea/Attacks.zip'); J=json.load(open('indexes/idx_attacks.json'))
NAMES=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]; OUT=os.path.expandvars('$HOME/scratch/stide65b'); os.makedirs(OUT,exist_ok=True)
N=7; MUL=np.uint64(1099511628211); V=1536
def one(t):
    with open(ZIP,'rb') as fh: fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw; n=len(b); pos=0; un=struct.unpack_from; ts0=None; p1=b.find(b'Attack Start'); p2=b.find(b'Attack Stop'); t1=t2=None; tt=0.0
    tid=[]; tok=[]; tm=[]
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        lsz=2 if bt==0x216 else 4 if bt==0x221 else None
        if lsz is not None:
            ts,td,_l,et,npar=un('<QQIHI',b,pos+10)
            if et not in (324,234,354,358):
                if ts0 is None: ts0=ts
                tt=(ts-ts0)/1e9
                if t1 is None and p1>=0 and pos<=p1<pos+bl: t1=tt
                if t2 is None and p2>=0 and pos<=p2<pos+bl: t2=tt
                if et&1==0:                                   # enter events only
                    k=512+2*un('<H',b,pos+36+npar*lsz)[0] if et<2 else et
                    tid.append(td); tok.append(min(k,V-2)); tm.append(tt)
        pos+=bl+(-bl%4)
    rid=int(t[1].split('/')[-1].split('.')[0])
    if t1 is None or len(tok)<N: return rid,None
    tid=np.array(tid); tok=np.array(tok,np.uint64); tm=np.array(tm); o=np.argsort(tid,kind='stable'); st=tid[o]; sk=tok[o]; sm=tm[o]
    code=np.zeros(len(sk),np.uint64)
    with np.errstate(over='ignore'):
        for i in range(N): code[N-1:]=code[N-1:]*MUL+sk[i:len(sk)-N+1+i]+np.uint64(1)
    ok=np.zeros(len(sk),bool); ok[N-1:]=st[N-1:]==st[:len(st)-N+1]
    return rid,dict(code=code[ok],time=sm[ok],start=t1,stop=t2,dur=tt)
def wins(r,lead=0.5):
    """n-gram codes per 0.2 s window: pre-attack, attack, and the window holding the start marker"""
    t1=r['start']; end=r['stop'] if r['stop'] is not None else r['dur']-0.5; f=lambda lo,hi: r['code'][(r['time']>=lo)&(r['time']<hi)]
    pre=[f(x,x+0.2) for x in np.arange(0.3,t1-0.3-0.2+1e-9,0.2)]; att=[f(x,x+0.2) for x in np.arange(t1+lead,end-0.1-0.2+1e-9,0.2)]
    return pre,att,f(t1-0.05,t1+0.15)
def auc(neg,pos):
    if len(neg)==0 or len(pos)==0: return float('nan')
    s=np.r_[neg,pos]; r=s.argsort().argsort()+1.0; u,inv=np.unique(s,return_inverse=True); rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
def evaluate(R):
    R=[r for r in R if r is not None]; W=[wins(r) for r in R]; rng=np.random.default_rng(0); folds=[]; folds_r=[]
    for f in range(5):
        te=list(range(f,len(R),5)); tr=[i for i in range(len(R)) if i%5!=f]
        normal=np.unique(np.concatenate([c for i in tr for c in W[i][0]]+[np.zeros(0,np.uint64)]))
        sc=lambda c: int((~np.isin(c,normal)).sum())
        sr=lambda c: float((~np.isin(c,normal)).mean()) if len(c) else 0.0
        folds.append([([sc(c) for c in W[i][0]],[sc(c) for c in W[i][1]],sc(W[i][2])) for i in te])
        folds_r.append([([sr(c) for c in W[i][0]],[sr(c) for c in W[i][1]],sr(W[i][2])) for i in te])
    def measures(fold):
        up=[];ua=[];mk=[];lp=[]
        for p,q,m in fold:
            k=min(len(p),len(q))
            if k: up.append(max(p[-k:])); ua.append(max(q[:k]))
            if p: lp.append(p[-1]); mk.append(m)
        return auc(np.array(up),np.array(ua)),auc(np.array(lp),np.array(mk)),auc(np.concatenate([p for p,_,_ in fold]+[[]]),np.concatenate([q for _,q,_ in fold]+[[]]))
    pt=np.nanmean([measures(f) for f in folds],0); bs=[]
    for _ in range(300): bs.append(np.nanmean([measures([f[j] for j in rng.integers(0,len(f),len(f))]) for f in folds],0))
    bs=np.array(bs)
    ptr=np.nanmean([measures(f) for f in folds_r],0); br=[]
    for _ in range(300): br.append(np.nanmean([measures([f[j] for j in rng.integers(0,len(f),len(f))]) for f in folds_r],0))
    br=np.array(br); expo=lambda j: float(np.median([len(c) for w in W for c in w[j]])) if any(len(w[j]) for w in W) else float('nan')
    return dict(share_recording_auc=float(ptr[0]),share_recording_auc_ci=[float(np.nanpercentile(br[:,0],2.5)),float(np.nanpercentile(br[:,0],97.5))],share_marker_auc=float(ptr[1]),share_window_auc=float(ptr[2]),
                ngrams_per_window_pre_median=expo(0),ngrams_per_window_attack_median=expo(1),
                recordings=len(R),attack_windows=int(sum(len(w[1]) for w in W)),recording_auc=float(pt[0]),recording_auc_ci=[float(np.nanpercentile(bs[:,0],2.5)),float(np.nanpercentile(bs[:,0],97.5))],marker_auc=float(pt[1]),window_auc=float(pt[2]))
if __name__=='__main__':
    if sys.argv[1]=='--summary':
        S={f[:-5]:json.load(open(os.path.join(OUT,f))) for f in sorted(os.listdir(OUT)) if f.endswith('.json')}
        for k,v in S.items(): print('%-15s recording AUC %s  window AUC %.3f  marker (positive control) %.3f  attack windows %d'%(k,('%.3f [%.2f, %.2f]'%(v['recording_auc'],*v['recording_auc_ci'])) if v['recording_auc']==v['recording_auc'] else '--',v['window_auc'],v['marker_auc'],v['attack_windows']))
        json.dump(S,open('results/stide_within.json','w'),indent=1); sys.exit()
    for name in sys.argv[1:]:
        f=os.path.join(OUT,name+'.json')
        if os.path.exists(f): continue
        k=NAMES.index(name); ts=sorted([t for t in J['index'] if t[0]==k],key=lambda t:int(t[1].split('/')[-1].split('.')[0])); t0=time.time()
        with Pool(4) as p: R=[r for _,r in sorted(p.map(one,ts,chunksize=2),key=lambda x:x[0])]
        res=evaluate(R); json.dump(res,open(f,'w')); print(name,res,'%.0f s'%(time.time()-t0),flush=True)
