"""Control for the within-recording protocol: in NORMAL recordings, are windows taken after 2.0 s
distinguishable from windows taken in 0.5-1.5 s? If yes, part of the PRE-vs-ATTACK separation in
Table 3 could be an effect of time-since-recording-start, not of the attack.
Same detector as Table 3 (PCA on event-name frequencies + log event count), 0.5 s windows."""
import numpy as np, json, gc
N={'Base':'wordpress-6-containerd-runc','App1':'jinja-2-containerd-runc','App2':'joomla-3-containerd-runc','Ver1':'wordpress-4-containerd-runc','Ver2':'wordpress-5-containerd-runc','Arch1':'wordpress-6-containerd-gvisor','Arch2':'wordpress-6-crio-runc'}
INTERNAL=[234,324,354,358]
def auc(neg,pos):
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
class PCAres:
    def fit(s,X,var=0.95):
        s.keep=X.std(0)>0; X=X[:,s.keep]; s.mu=X.mean(0); s.sd=X.std(0)+0.05; Z=(X-s.mu)/s.sd
        w,Q=np.linalg.eigh(Z.T@Z); o=np.argsort(-w); e=np.maximum(w[o],0); s.k=int(np.searchsorted(np.cumsum(e)/e.sum(),var))+1; s.V=Q[:,o].T[:s.k]; return s
    def score(s,X):
        ex=(X[:,~s.keep]**2).sum(1); Z=(X[:,s.keep]-s.mu)/s.sd; R=Z-(Z@s.V.T)@s.V; return (R**2).sum(1)+ex/0.05**2
def Fq(c): c=c.astype(float); tot=np.maximum(c.sum(1,keepdims=True),1); return np.c_[np.log1p(c/tot*1e4),np.log(tot)]
R={}
print('%-6s %22s %22s %22s'%('cond','AUC early vs 2.0-3.5 s','AUC early vs 5-7 s','AUC early vs 10-12 s'))
for k,v in N.items():
    d=np.load('features_v2_normal/%s.npz'%v); o=np.argsort(d['ids'])[5:]; tb=d['tb'][o]; n=len(tb); ntr=int(n*0.6)
    def W(recs,b0,b1):
        x=tb[recs,b0:b1].astype(np.int64); x[:,:,INTERNAL]=0; return x.reshape(-1,x.shape[2])
    tr=np.arange(ntr); te=np.arange(ntr,n)
    m=PCAres().fit(Fq(W(tr,1,3))); sn=m.score(Fq(W(te,1,3))); row={}
    for name,(b0,b1) in {'2.0-3.5':(4,7),'5-7':(10,14),'10-12':(20,24)}.items(): row[name]=auc(sn,m.score(Fq(W(te,b0,b1))))
    R[k]=row; print('%-6s %22.3f %22.3f %22.3f'%(k,row['2.0-3.5'],row['5-7'],row['10-12'])); del tb,d; gc.collect()
json.dump(R,open('results/time_placebo.json','w'),indent=1)
