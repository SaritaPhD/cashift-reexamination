"""Sensitivity of the corrected-window results (Table 7) to window length and marker margin.
Detectors: gated novelty with the frozen open-model gate (lidds_study/frozen_gate.json) and the
Base-trained PCA on event-name frequencies. Enter events only. Needs the caches written by 50/51."""
import numpy as np, json, glob, os, pickle, gc
V=json.load(open('event_vocabulary.json')); ENT=np.array(sorted(int(k) for k,e in V.items() if e['dir']=='>')); NAME=np.array([V[str(t)]['name'] for t in ENT]); nE=len(ENT)
GATE=set(json.load(open('../lidds_study/frozen_gate.json'))['gate'])
VAL,TOTV,TEST,TOTT,_,_,_,_=pickle.load(open(os.path.expanduser('~/scratch/gate/windows.pkl'),'rb')); TRAIN,SEEN,RESET=pickle.load(open(os.path.expanduser('~/scratch/gate/train_reset.pkl'),'rb'))
nov=np.isin(NAME,list(GATE))&~SEEN
def auc(neg,pos):
    if len(neg)==0 or len(pos)==0: return float('nan')
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
class PCAres:
    def fit(s,X,var=0.95):
        s.keep=X.std(0)>0; X=X[:,s.keep]; s.mu=X.mean(0); s.sd=X.std(0)+0.05; Z=(X-s.mu)/s.sd
        w,v=np.linalg.eigh(Z.T@Z); o=np.argsort(-w); w=np.maximum(w[o],0); s.k=int(np.searchsorted(np.cumsum(w)/w.sum(),var))+1; s.V=v[:,o[:s.k]].T; return s
    def score(s,X):
        extra=(X[:,~s.keep]**2).sum(1); Z=(X[:,s.keep]-s.mu)/s.sd; R=Z-(Z@s.V.T)@s.V; return (R**2).sum(1)+extra/0.05**2
def Fq(c):
    c=c.astype(np.float64); tot=np.maximum(c.sum(1,keepdims=True),1); return np.c_[np.log1p(c/tot*1e4),np.log(tot)]
def merge(x,k):                                         # (rec, 25, nE) 0.5 s windows -> k consecutive windows summed
    n=(x.shape[1]//k)*k; return x[:,:n].reshape(x.shape[0],n//k,k,nE).sum(2).reshape(-1,nE)
A={}
for f in sorted(glob.glob('features_v2_attack/C*.npz')):
    d=np.load(f); A[os.path.basename(f)[:-4]]=dict(tb=d['tb'][:,:,ENT].astype(np.float32),start=d['start'],stop=d['stop'],dur=d['dur']); del d; gc.collect()
OUT={}; rng=np.random.default_rng(0)
print('%-7s %-7s | gated novelty: max normal flagged, median pre flagged, sets with window recall >= 0.5, sets with windows | PCA (Base-trained): median AUC attack vs pre, sets < 0.75, sets > 0.95'%('window','margin'))
for wl in (0.5,1.0):
    k=int(wl/0.5); nb=int(wl*10); tr=merge(TRAIN,k); pca=PCAres().fit(Fq(tr[rng.choice(len(tr),min(8000,len(tr)),replace=False)]))
    fpr=max(float((merge(x,k)[:,nov].sum(1)>0).mean()) for x in TEST.values())
    for mg in (0.2,0.3,0.5):
        m=int(round(mg*10)); rec=[]; pref=[]; aucs=[]
        for a,d in A.items():
            P=[]; X=[]
            for i in range(len(d['start'])):
                st=d['start'][i]; sp=d['stop'][i]; end=sp if sp==sp else d['dur'][i]-0.5; ks=int(np.floor(st*10)); ke=int(np.floor(end*10)); t=d['tb'][i]
                X+=[t[x:x+nb].sum(0) for x in range(ks+m,ke-m-nb+1,nb)]; P+=[t[x:x+nb].sum(0) for x in range(m,ks-m-nb+1,nb)]
            if not X or not P: continue
            X=np.array(X); P=np.array(P); rec.append(float((X[:,nov].sum(1)>0).mean())); pref.append(float((P[:,nov].sum(1)>0).mean())); aucs.append(auc(pca.score(Fq(P)),pca.score(Fq(X))))
        r=dict(max_normal_fpr=fpr,median_pre_fpr=float(np.median(pref)),sets_recall_ge_0p5=int(sum(x>=0.5 for x in rec)),sets=len(rec),pca_median_auc=float(np.median(aucs)),pca_sets_below_0p75=int(sum(x<0.75 for x in aucs)),pca_sets_above_0p95=int(sum(x>0.95 for x in aucs)))
        OUT['%.1f_%.1f'%(wl,mg)]=r
        print('%-7.1f %-7.1f | %.3f  %.3f  %d  %d | %.3f  %d  %d'%(wl,mg,fpr,r['median_pre_fpr'],r['sets_recall_ge_0p5'],r['sets'],r['pca_median_auc'],r['pca_sets_below_0p75'],r['pca_sets_above_0p95']))
json.dump(OUT,open('results/sensitivity_windows.json','w'),indent=1)
