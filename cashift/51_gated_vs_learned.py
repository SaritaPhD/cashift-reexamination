"""Gated novelty and a learned baseline under the same deployment setting (20 Nov 2026).

Deployment setting: everything is fitted on Base normals only and then applied, unchanged, to
(a) normal test recordings of all seven conditions and (b) the 20 attack sets, whose recordings
come from environments the detector has never seen. For every attack set the PRE windows (before
the authors' "Attack Start" marker) are same-environment negatives and the ATTACK windows (between
the markers, 0.3 s margins) are positives. Windows are 0.5 s. Only ENTER events are used.

Detectors
 gate-count     number of gated events; threshold = 99th percentile over Base validation windows
 gated-novelty  number of gated events whose type never occurs in Base training recordings; flag if >= 1
                (the system-call form of "severe template not in the benign severe vocabulary")
 novelty        number of events of ANY type unseen in Base training; flag if >= 1 (no gate; control)
 PCA            residual of a PCA on event-name frequencies (as in Table 2), Base threshold
 PCA + reset    same, threshold re-estimated from 50 unlabeled normal recordings of the test condition
                (for attack sets: from the PRE windows of the first 50 recordings; evaluated on the rest)
"""
import numpy as np, glob, os, json, gc, pickle, sys
V=json.load(open('event_vocabulary.json'))
GATE={'process':['execve','execveat','clone','clone3','fork','vfork'],
      'privilege':['setuid','setgid','setresuid','setresgid','setreuid','setregid','setgroups','capset','keyctl','seccomp'],
      'namespace':['setns','unshare','mount','umount','umount2','chroot','pivot_root'],
      'kernel':['ptrace','init_module','finit_module','bpf','perf_event_open','userfaultfd']}
ENT=np.array(sorted(int(k) for k,e in V.items() if e['dir']=='>')); col={t:i for i,t in enumerate(ENT)}
ALLN={n for L in GATE.values() for n in L}; G=np.array(sorted(col[int(k)] for k,e in V.items() if e['dir']=='>' and e['name'] in ALLN))
N={'Base':'wordpress-6-containerd-runc','App1':'jinja-2-containerd-runc','App2':'joomla-3-containerd-runc','Ver1':'wordpress-4-containerd-runc','Ver2':'wordpress-5-containerd-runc','Arch1':'wordpress-6-containerd-gvisor','Arch2':'wordpress-6-crio-runc'}
def auc(neg,pos):
    if len(neg)==0 or len(pos)==0: return float('nan')
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
C1=os.path.expanduser('~/scratch/gate/windows.pkl'); C2=os.path.expanduser('~/scratch/gate/train_reset.pkl')
VAL,TOTV,TEST,TOTT,ATT,TOTA,PRE,MK=pickle.load(open(C1,'rb'))
if os.path.exists(C2): TRAIN,SEEN,RESET=pickle.load(open(C2,'rb'))
else:
    RESET={}
    for k,v in N.items():
        d=np.load('features_v2_normal/%s.npz'%v); o=np.argsort(d['ids'])[5:]; n=len(o); a=int((n-n//10)*0.8); b=n-n//10
        if k=='Base':
            TRAIN=d['tb'][o[:a]][:,4:29][:,:,ENT].astype(np.float32); SEEN=np.zeros(len(ENT),bool)
            for j in range(0,a,100): SEEN|=d['tb'][o[j:min(j+100,a)]][:,:,ENT].sum((0,1))>0      # whole training recordings
        else: RESET[k]=d['tb'][o[b-50:b]][:,4:29][:,:,ENT].astype(np.float32)
        del d; gc.collect()
    pickle.dump((TRAIN,SEEN,RESET),open(C2,'wb'),protocol=4)
    if '--cache-only' in sys.argv: sys.exit()
nE=len(ENT); flat=lambda x: x.reshape(-1,nE)
class PCAres:
    def fit(s,X,var=0.95):
        s.keep=X.std(0)>0; X=X[:,s.keep]; s.mu=X.mean(0); s.sd=X.std(0)+0.05; Z=(X-s.mu)/s.sd
        w,v=np.linalg.eigh(Z.T@Z); o=np.argsort(-w); w=np.maximum(w[o],0); s.k=int(np.searchsorted(np.cumsum(w)/w.sum(),var))+1; s.V=v[:,o[:s.k]].T; return s
    def score(s,X):
        extra=(X[:,~s.keep]**2).sum(1); Z=(X[:,s.keep]-s.mu)/s.sd; R=Z-(Z@s.V.T)@s.V; return (R**2).sum(1)+extra/0.05**2
def Fq(c):
    c=c.astype(np.float64); tot=np.maximum(c.sum(1,keepdims=True),1); return np.c_[np.log1p(c/tot*1e4),np.log(tot)]
sub=np.random.default_rng(0).choice(len(flat(TRAIN)),8000,replace=False)
pca=PCAres().fit(Fq(flat(TRAIN)[sub]))
NOVG=G[~SEEN[G]]; NOVA=np.where(~SEEN)[0]
print('gated types seen in Base training (never count as novel): %s'%', '.join(sorted({V[str(ENT[i])]['name'] for i in G[SEEN[G]]})))
print('gated types unseen in Base training: %s'%', '.join(sorted({V[str(ENT[i])]['name'] for i in NOVG})))
DET={'gate-count':lambda X: X[:,G].sum(1),'gated-novelty':lambda X: X[:,NOVG].sum(1),'novelty':lambda X: X[:,NOVA].sum(1),'PCA':lambda X: pca.score(Fq(X))}
THR={'gate-count':float(np.quantile(DET['gate-count'](flat(VAL)),0.99)),'gated-novelty':0.5,'novelty':0.5,'PCA':float(np.quantile(DET['PCA'](flat(VAL)),0.99))}
OUT={'thresholds':THR,'pca_components':int(pca.k),'normal_fpr':{},'attack':{}}
print('\nNormal test windows flagged (Base thresholds; last column = threshold reset on 50 unlabeled recordings of that condition)')
print('  %-6s %10s %13s %8s %6s %11s'%('test','gate-count','gated-novelty','novelty','PCA','PCA + reset'))
for k,x in TEST.items():
    r={n:float((f(flat(x))>THR[n]).mean()) for n,f in DET.items()}
    r['PCA + reset']=float((DET['PCA'](flat(x))>np.quantile(DET['PCA'](flat(RESET[k])),0.99)).mean()) if k in RESET else r['PCA']
    OUT['normal_fpr'][k]=r; print('  %-6s %10.3f %13.3f %8.3f %6.3f %11.3f'%(k,r['gate-count'],r['gated-novelty'],r['novelty'],r['PCA'],r['PCA + reset']))
print('\nAttack sets: recall on ATTACK windows / false alarms on PRE windows of the same recordings / AUC (ATTACK vs PRE)')
names=['gate-count','gated-novelty','novelty','PCA','PCA + reset']
print('  %-15s %5s | '%('attack set','wins')+' | '.join('%-17s'%n for n in names))
for a in ATT:
    L=ATT[a]; nw=[len(w) for w in L]
    if sum(nw)==0: continue
    X=np.concatenate(L); P=PRE[a]; row={'windows':int(len(X))}
    for n,f in DET.items():
        sx,sp=f(X),f(P); row[n]=dict(recall=float((sx>THR[n]).mean()),pre_fpr=float((sp>THR[n]).mean()),auc=auc(sp,sx),segment_recall=float(np.mean([bool((f(w[:25])>THR[n]).any()) for w in L if len(w)])))
    # reset for PCA: threshold from PRE windows of the first 50 recordings, evaluate on the remaining recordings
    npre=len(P)//len(L); cut=50*npre; rest=np.concatenate(L[50:]) if sum(nw[50:]) else np.zeros((0,nE),np.float32)
    if cut>0 and len(P)>cut and len(rest):
        t=np.quantile(DET['PCA'](P[:cut]),0.99); row['PCA + reset']=dict(recall=float((DET['PCA'](rest)>t).mean()),pre_fpr=float((DET['PCA'](P[cut:])>t).mean()),auc=auc(DET['PCA'](P[cut:]),DET['PCA'](rest)))
    OUT['attack'][a]=row
    print('  %-15s %5d | '%(a,len(X))+' | '.join(('%.2f / %.2f / %.2f'%(row[n]['recall'],row[n]['pre_fpr'],row[n]['auc'])).ljust(17) if n in row else 'n/a'.ljust(17) for n in names))
S={}
for n in names:
    rows=[r[n] for r in OUT['attack'].values() if n in r]
    S[n]=dict(sets=len(rows),median_auc=float(np.median([x['auc'] for x in rows])),sets_auc_ge_0p9=int(sum(x['auc']>=0.9 for x in rows)),median_pre_fpr=float(np.median([x['pre_fpr'] for x in rows])),max_pre_fpr=float(max(x['pre_fpr'] for x in rows)),
              sets_usable=int(sum(x['recall']>=0.5 and x['pre_fpr']<=0.1 for x in rows)),max_normal_fpr=float(max(v[n] for v in OUT['normal_fpr'].values())))
OUT['summary']=S
print('\n  %-14s %5s %10s %10s %12s %11s %14s %s'%('detector','sets','median AUC','AUC>=0.9','med PRE FPR','max PRE FPR','max normal FPR','sets with recall>=0.5 and PRE FPR<=0.1'))
for n,s in S.items(): print('  %-14s %5d %10.3f %10d %12.3f %11.3f %14.3f %d'%(n,s['sets'],s['median_auc'],s['sets_auc_ge_0p9'],s['median_pre_fpr'],s['max_pre_fpr'],s['max_normal_fpr'],s['sets_usable']))
json.dump(OUT,open('results/gated_vs_learned.json','w'),indent=1)
