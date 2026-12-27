"""SemPCA-style baseline on CAShift, three ways (27 Nov 2026). Our implementation following the
description in Yang et al., "Try with Simpler" (TOSEM); the authors' artifact is not used because
it requires Python 3.8 / scikit-learn 0.24.2 and starts from raw log files.
  event vector    = TF-IDF-weighted sum of the GloVe 6B 300-d vectors of the words in the event name
                    (name split at '_' and digits; words without a vector are dropped)
  sequence vector = sum of the event vectors of the sequence (variant: mean, which removes length)
  detector        = PCA fitted on Base normal sequences (centred, 95% variance); score = squared
                    residual. Thresholds as for the other baselines.
Enter events only. Whole logs are built from the count features: consecutive time buckets are
joined until a target number of events is reached (the authors' 10,000 printed events for training
logs and 5,000-15,000 for test logs, i.e. half as many enter events; same rule for the equalised attack slices), so lengths match the authors' logs to
within one bucket. Needs glove.6B.300d.zip (Zenodo 4925376) and the caches of 50/51."""
import numpy as np, json, glob, os, pickle, re, zipfile, gc
P=os.path.expandvars('$HOME/mnt/paper_2_idea'); V=json.load(open('event_vocabulary.json'))
ENT=np.array(sorted(int(k) for k,e in V.items() if e['dir']=='>')); NAME=[V[str(t)]['name'] for t in ENT]; nE=len(ENT)
N={'Base':'wordpress-6-containerd-runc','App1':'jinja-2-containerd-runc','App2':'joomla-3-containerd-runc','Ver1':'wordpress-4-containerd-runc','Ver2':'wordpress-5-containerd-runc','Arch1':'wordpress-6-containerd-gvisor','Arch2':'wordpress-6-crio-runc'}
words=lambda n: [w for w in re.split(r'[_\d]+',n.lower()) if w]
need=sorted({w for n in NAME for w in words(n)}); GC=os.path.expanduser('~/scratch/glove_needed.pkl')
if os.path.exists(GC): GV=pickle.load(open(GC,'rb'))
else:
    b=zipfile.ZipFile(P+'/glove.6B.300d.zip').read('glove.6B.300d'); nl=b.index(b'\n'); nv,dim=map(int,b[:nl].split()); pos=nl+1; want={w.encode() for w in need}; GV={}
    for _ in range(nv):
        sp=b.index(b' ',pos); w=b[pos:sp].lstrip(b'\n')
        if w in want: GV[w.decode()]=np.frombuffer(b,dtype='<f4',count=dim,offset=sp+1).copy()
        pos=sp+1+4*dim
    del b; gc.collect(); pickle.dump(GV,open(GC,'wb'))
uniq=sorted(set(NAME)); df={w:sum(w in words(n) for n in uniq) for w in need}
E=np.zeros((nE,300))
for j,n in enumerate(NAME):
    ws=words(n)
    for w in set(ws):
        if w in GV: E[j]+=(ws.count(w)/len(ws))*np.log(len(uniq)/df[w])*GV[w]
has=np.abs(E).sum(1)>0
def f1mix(rec,fpr,na=200,nn=150):
    tp=rec*na; fp=fpr*nn; return 2*tp/(2*tp+fp+(1-rec)*na) if tp>0 else 0.0
def auc(neg,pos):
    if len(neg)==0 or len(pos)==0: return float('nan')
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
def best_thr(neg,pos):
    best=(-1,None)
    for t in np.unique(np.r_[neg,pos]):
        f=f1mix((pos>=t).mean(),(neg>=t).mean())
        if f>best[0]: best=(f,t)
    return best[1]
def spearman(x,y):
    rx=np.argsort(np.argsort(x)).astype(float); ry=np.argsort(np.argsort(y)).astype(float); rx-=rx.mean(); ry-=ry.mean(); return float((rx*ry).sum()/np.sqrt((rx**2).sum()*(ry**2).sum()))
class PCAres:
    def fit(s,X,var=0.95):
        s.mu=X.mean(0); Z=X-s.mu; w,v=np.linalg.eigh(Z.T@Z); o=np.argsort(-w); w=np.maximum(w[o],0); s.k=int(np.searchsorted(np.cumsum(w)/w.sum(),var))+1; s.V=v[:,o[:s.k]].T; return s
    def score(s,X):
        Z=X-s.mu; R=Z-(Z@s.V.T)@s.V; return (R**2).sum(1)
def join(tb,rng,lo,hi):
    """tb: (buckets, nE) counts of one recording -> list of logs (count vectors) of about U(lo,hi) events."""
    out=[]; acc=np.zeros(nE); tgt=rng.integers(lo,hi+1)
    for row in tb:
        acc=acc+row
        if acc.sum()>=tgt: out.append(acc); acc=np.zeros(nE); tgt=rng.integers(lo,hi+1)
    return out
def grow(ev,i0,tgt):
    """Buckets [i0, i1) starting at i0 and extended forward (then backward if the recording ends) until tgt events."""
    i1=i0; acc=0.0; n=len(ev)
    while acc<tgt and i1<n: acc+=ev[i1]; i1+=1
    while acc<tgt and i0>0: i0-=1; acc+=ev[i0]
    return i0,i1
# The authors' logs count printed events (enter and exit). Only enter events are used here, so the
# targets are halved: 5,000 for training logs and 2,500-7,500 for test logs and equalised slices.
TRAIN_EVENTS=5000; LO,HI=2500,7500
# ---------------- data
NORM={}
for k,v in N.items():
    d=np.load('features_v2_normal/%s.npz'%v); o=np.argsort(d['ids'])[5:]; n=len(o); a=int((n-n//10)*0.8); b=n-n//10; tb=d['tb'][:,:,ENT]
    NORM[k]=dict(train=tb[o[:a]] if k=='Base' else None,test=tb[o[b:]]); del d,tb; gc.collect()
ATT={}
for f in sorted(glob.glob('features_v2_attack/C*.npz')):
    d=np.load(f); ATT[os.path.basename(f)[:-4]]=dict(tb=d['tb'][:,:,ENT],start=d['start']); del d
tot=sum(x['test'].sum((0,1)).astype(float) for x in NORM.values()); cover=float(tot[has].sum()/tot.sum())
print('event names: %d, with a GloVe vector for at least one word: %d | share of normal test events that have a vector: %.3f | words missing: %s'%(len(uniq),len({n for n,h in zip(NAME,has) if h}),cover,[w for w in need if w not in GV][:40]))
C=list(N); RES={'coverage_events':cover,'A_B':{},'C':{}}
# ---------------- A and B: whole logs, five seeds for the random parts
for rep in ('sum','mean'):
    acc={}
    for seed in range(5):
        rng=np.random.default_rng(seed)
        TR=np.array([l for r in NORM['Base']['train'][rng.choice(len(NORM['Base']['train']),300,replace=False)] for l in join(r.astype(float),rng,TRAIN_EVENTS,TRAIN_EVENTS)])
        vec=lambda Cn: (Cn@E) if rep=='sum' else (Cn@E)/np.maximum(Cn.sum(1,keepdims=True),1)
        pca=PCAres().fit(vec(TR)); neg={}; nlen={}
        for k in C:
            L=np.array([l for r in NORM[k]['test'] for l in join(r.astype(float),rng,LO,HI)]); neg[k]=pca.score(vec(L)); nlen[k]=L.sum(1)
        W=[];EA=[];ER=[]
        for a,d in ATT.items():
            for i in range(len(d['tb'])):
                t=d['tb'][i].astype(float); ev=t.sum(1); cum=np.r_[0,np.cumsum(ev)]; total=cum[-1]; W.append(t.sum(0)); ks=int(np.floor(d['start'][i]*10))
                n=len(ev); tgt=min(int(rng.integers(LO,HI+1)),int(total))
                i0,i1=grow(ev,min(ks,n-1),tgt); EA.append(t[i0:i1].sum(0)); j0,j1=grow(ev,int(rng.integers(0,int((ev>0).nonzero()[0].max())+1)),tgt); ER.append(t[j0:j1].sum(0))
        for lab,POS in [('A. As published',np.array(W)),('B. Equalised, slice with attack start',np.array(EA)),('B. Equalised, random slice',np.array(ER))]:
            ps=pca.score(vec(POS)); thr=best_thr(neg['Base'],ps); r=acc.setdefault(lab,dict(f1={k:[] for k in C},auc={k:[] for k in C},corr=[],pos_len=[],neg_len=[]))
            for k in C: r['f1'][k].append(f1mix((ps>=thr).mean(),(neg[k]>=thr).mean())); r['auc'][k].append(auc(neg[k],ps))
            r['corr'].append(spearman(np.r_[neg['Base'],ps],np.r_[nlen['Base'],POS.sum(1)])); r['pos_len'].append(float(np.median(POS.sum(1)))); r['neg_len'].append(float(np.median(nlen['Base'])))
    RES['A_B'][rep]={lab:dict(f1={k:[float(np.mean(v)),float(min(v)),float(max(v))] for k,v in r['f1'].items()},auc={k:[float(np.mean(v)),float(min(v)),float(max(v))] for k,v in r['auc'].items()},corr=[float(np.mean(r['corr'])),float(min(r['corr'])),float(max(r['corr']))],median_events_attack=float(np.mean(r['pos_len'])),median_events_normal=float(np.mean(r['neg_len'])),pca_components=int(pca.k)) for lab,r in acc.items()}
    print('\n=== whole logs, sequence vector = %s of event vectors (mean over 5 seeds)'%rep)
    for lab,r in RES['A_B'][rep].items():
        print('  %-38s F1 %s | AUC %s | corr(score, length) %+.2f | median events attack %d normal %d'%(lab,' '.join('%.3f'%r['f1'][k][0] for k in C),' '.join('%.2f'%r['auc'][k][0] for k in C),r['corr'][0],r['median_events_attack'],r['median_events_normal']))
# ---------------- C: corrected 0.5 s windows (same windows as Table 7)
VAL,_,TEST,_,AW,_,PRE,_=pickle.load(open(os.path.expanduser('~/scratch/gate/windows.pkl'),'rb')); TRAIN,_,_=pickle.load(open(os.path.expanduser('~/scratch/gate/train_reset.pkl'),'rb'))
flat=lambda x: x.reshape(-1,nE).astype(np.float64)
rng=np.random.default_rng(0); T=flat(TRAIN); pca=PCAres().fit(T[rng.choice(len(T),8000,replace=False)]@E); thr=float(np.quantile(pca.score(flat(VAL)@E),0.99))
Cw=dict(threshold=round(thr,6),pca_components=int(pca.k),normal_fpr={k:float((pca.score(flat(x)@E)>thr).mean()) for k,x in TEST.items()},attack={})
for a in AW:
    if sum(len(w) for w in AW[a])==0: continue
    X=np.concatenate(AW[a]).astype(np.float64); sx=pca.score(X@E); sp=pca.score(PRE[a].astype(np.float64)@E); Cw['attack'][a]=dict(windows=int(len(X)),recall=float((sx>thr).mean()),pre_fpr=float((sp>thr).mean()),auc=auc(sp,sx))
RES['C']=Cw; v=[x['auc'] for x in Cw['attack'].values()]
print('\n=== corrected 0.5 s windows\n  normal windows flagged: %s\n  pre-attack windows flagged, median over sets: %.2f | AUC attack vs pre-attack: median %.3f, below 0.75 in %d of %d sets, above 0.95 in %d (%s)'%(' '.join('%s %.3f'%(k,x) for k,x in Cw['normal_fpr'].items()),np.median([x['pre_fpr'] for x in Cw['attack'].values()]),np.median(v),sum(x<0.75 for x in v),len(v),sum(x>0.95 for x in v),', '.join(a for a,x in Cw['attack'].items() if x['auc']>0.95)))
json.dump(RES,open('results/sempca_results.json','w'),indent=1)
