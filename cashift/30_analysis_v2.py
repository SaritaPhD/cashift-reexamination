"""CAShift re-examination, all tables, on features v2 (events as Sysdig prints them; the four
Sysdig-internal event types are excluded from every feature vector and every event count).
Run from a folder containing features_v2_normal/, features_v2_attack/ (or v2n/, v2a/)."""
import numpy as np, glob, os, json, gc
FN='features_v2_normal' if os.path.isdir('features_v2_normal') else 'v2n'; FA='features_v2_attack' if os.path.isdir('features_v2_attack') else 'v2a'
N={'Base':'wordpress-6-containerd-runc','App1':'jinja-2-containerd-runc','App2':'joomla-3-containerd-runc','Ver1':'wordpress-4-containerd-runc','Ver2':'wordpress-5-containerd-runc','Arch1':'wordpress-6-containerd-gvisor','Arch2':'wordpress-6-crio-runc'}
PUB={'Base':0.990,'App1':0.934,'App2':0.929,'Ver1':0.942,'Ver2':0.930,'Arch1':0.747,'Arch2':0.739}
PUBAD={'App1':0.9922,'App2':0.9924,'Ver1':0.9664,'Ver2':0.9743,'Arch1':0.9404,'Arch2':0.9373}
APPLVL={'CVE-2016-10033','CVE-2016-4029','CVE-2016-5487','CVE-2019-17671','CWE-400','CVE-2015-8562','CVE-2017-8917','CVE-2021-23132','CVE-2023-23752','CVE-2019-8341'}
INTERNAL=[234,324,354,358]
def clean(c): c=c.astype(np.int64); c[...,INTERNAL]=0; return c
def f1(rec,fpr,na=200,nn=150):
    tp=rec*na; fp=fpr*nn; return 2*tp/(2*tp+fp+(1-rec)*na) if tp>0 else 0.0
def split(n): t=n-n//10; return slice(0,t),slice(t,n)
def auc(neg,pos):
    if len(neg)==0 or len(pos)==0: return float('nan')
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
class PCAres:
    def fit(s,X,var=0.95):
        s.keep=X.std(0)>0; X=X[:,s.keep] if s.keep.any() else X
        s.allcols=None; s.mu=X.mean(0); s.sd=X.std(0)+0.05; Z=(X-s.mu)/s.sd
        U,S,Vt=np.linalg.svd(Z,full_matrices=False); e=S**2; s.k=int(np.searchsorted(np.cumsum(e)/e.sum(),var))+1; s.V=Vt[:s.k]; return s
    def score(s,X):
        extra=(X[:,~s.keep]**2).sum(1)                      # tokens never seen in training
        Z=(X[:,s.keep]-s.mu)/s.sd; R=Z-(Z@s.V.T)@s.V; return (R**2).sum(1)+extra/0.05**2
def Fq(c,rate=False):
    c=c.astype(float); tot=np.maximum(c.sum(1,keepdims=True),1); X=np.log1p(c/tot*1e4)
    return np.c_[X,np.log(tot)] if rate else X
rng=np.random.default_rng(0); R={}
# ---------------- load normals (whole recording, 0-1.5 s, 2-3 s), one set at a time
D={}
for k,v in N.items():
    d=np.load('%s/%s.npz'%(FN,v)); o=np.argsort(d['ids']); tb=d['tb'][o]
    D[k]=dict(whole=clean(tb.sum(1,dtype=np.int64)),pre=clean(tb[:,0:3].sum(1,dtype=np.int64)),dur=d['dur'][o]); del tb,d; gc.collect()
A={}
for f in sorted(glob.glob(FA+'/C*.npz')):
    d=np.load(f); o=np.argsort(d['ids']); A[os.path.basename(f)[:-4]]=dict(tb=d['tb'][o],dur=d['dur'][o],start=d['start'][o],stop=d['stop'][o])
Aw=np.concatenate([clean(a['tb'].sum(1,dtype=np.int64)) for a in A.values()]); Apre=np.concatenate([clean(a['tb'][:,0:15].sum(1,dtype=np.int64)) for a in A.values()]); Adur=np.concatenate([a['dur'] for a in A.values()])
b=D['Base']; nb=len(b['dur']); pool,te=split(nb); ntr=int(pool.stop*0.8); tr=slice(0,ntr); va=slice(ntr,pool.stop)
# ---------------- Table 1
lo,hi=float(b['dur'][tr].min()-0.1),float(b['dur'][tr].max()+0.1); miss=int(((Adur>=lo)&(Adur<=hi)).sum())
alln=np.concatenate([b['dur'][ntr:]]+[d['dur'] for k,d in D.items() if k!='Base']); fp=int(((alln<lo)|(alln>hi)).sum())
ane=Aw.sum(1); nne=np.concatenate([d['whole'].sum(1) for d in D.values()])
R['table1']=dict(interval=[lo,hi],attacks=len(Adur),attacks_missed=miss,normals=len(alln),normals_flagged=fp,fpr_upper95=1-0.05**(1/len(alln)),
    attack_printed_events_min=int(ane.min()),attack_printed_events_median=int(np.median(ane)),attack_over_15000=int((ane>15000).sum()),
    normal_printed_events_median=int(np.median(nne)),attack_dur=[float(Adur.min()),float(np.median(Adur)),float(Adur.max())],normal_dur=[float(alln.min()),float(alln.max())])
print('TABLE 1  length rule [%.2f, %.2f] s: missed %d of %d attacks; flagged %d of %d normals. Attack recordings: min %d printed events, %d of %d above 15,000'%(lo,hi,miss,len(Adur),fp,len(alln),ane.min(),(ane>15000).sum(),len(ane)))
# ---------------- Table 2 (whole recording) and pre-attack window
def boot(sn,sa,thr_fn,B=1000):
    f=[]
    for _ in range(B):
        t=thr_fn(); f.append(f1((rng.choice(sa,len(sa))>t).mean(),(rng.choice(sn,len(sn))>t).mean()))
    return [float(x) for x in np.percentile(f,[2.5,97.5])]
for key,AX,label in [('whole',Aw,'TABLE 2  whole recording'),('pre',Apre,'PRE-ATTACK  first 1.5 s only')]:
    m=PCAres().fit(Fq(b[key][tr])); thr=np.quantile(m.score(Fq(b[key][va])),0.99); sa=m.score(Fq(AX)); res={}
    print('\n%s | PCA k=%d on %d event names seen in training | attack recall at Base threshold %.4f'%(label,m.k,int(m.keep.sum()),(sa>thr).mean()))
    print('   %-6s %7s %18s %7s | reset N=10 / 50 / 100: F1 [95%% CI] | published / published with labeled retraining'%('test','FPR','F1 [95% CI]','AUC'))
    for k,d in D.items():
        p,t=split(len(d['dur'])); s=m.score(Fq(d[key])); sn=s[t]; fpr=float((sn>thr).mean()); rec=float((sa>thr).mean()); ci=boot(sn,sa,lambda: thr)
        row=dict(n=int(len(sn)),fpr=fpr,recall=rec,f1=f1(rec,fpr),f1_ci=ci,auc=auc(sn,sa),published=PUB[k]); cells=[]
        if k!='Base':
            for Nn in [10,50,100]:
                fn=lambda: np.quantile(rng.choice(s[p],Nn,replace=False),0.99); ff=[];rr=[]
                for _ in range(200):
                    th=fn(); ff.append((sn>th).mean()); rr.append((sa>th).mean())
                c=boot(sn,sa,fn); row['reset_%d'%Nn]=dict(fpr=float(np.mean(ff)),recall=float(np.mean(rr)),f1=f1(np.mean(rr),np.mean(ff)),f1_ci=c); cells.append('%.3f[%.2f-%.2f]'%(row['reset_%d'%Nn]['f1'],c[0],c[1]))
            row['published_labeled']=PUBAD[k]
        res[k]=row
        print('   %-6s %7.4f %7.3f[%.3f-%.3f] %7.4f | %s | %.3f / %s'%(k,fpr,row['f1'],ci[0],ci[1],row['auc'],'  '.join(cells),PUB[k],'%.3f'%PUBAD[k] if k in PUBAD else '-'))
    if key=='pre':
        sn=m.score(Fq(b[key]))[te]; per={}; i=0
        for name,a in A.items(): per[name]=auc(sn,sa[i:i+len(a['dur'])]); i+=len(a['dur'])
        res['per_attack_auc_vs_base']=per; print('   per attack set AUC vs Base normals: min %.3f, max %.3f'%(min(per.values()),max(per.values())))
    R['table2' if key=='whole' else 'preattack']=res
# ---------------- Table 3 within-recording
W=4; S={}
for name,a in A.items():
    recs=[]
    for i in range(len(a['dur'])):
        ks=int(np.floor(a['start'][i]*10)); end=a['stop'][i] if a['stop'][i]==a['stop'][i] else a['dur'][i]-0.5; ke=int(np.floor(end*10)); tb=a['tb'][i]
        g=lambda lo_,hi_: clean(np.array([tb[x:x+W].sum(0,dtype=np.int64) for x in range(lo_,hi_-W+1,W)]).reshape(-1,tb.shape[1]))
        recs.append(dict(pre=g(3,ks-3),att=g(ks+3,ke-3),mk=clean(tb[ks-2:ks+2].sum(0,dtype=np.int64)[None,:]),gap=float(end-a['start'][i])))
    S[name]=recs
def stack(recs,key):
    L=[r[key] for r in recs if len(r[key])]; return np.concatenate(L) if L else np.zeros((0,Aw.shape[1]),np.int64)
T3={}
for mode in ['same_set','held_out_set']:
    res={}
    for k,recs in S.items():
        if mode=='same_set':
            m=PCAres().fit(Fq(stack(recs[:60],'pre'),True)); thr=np.quantile(m.score(Fq(stack(recs[60:75],'pre'),True)),0.99); test=recs[75:]
        else:
            m=PCAres().fit(Fq(np.concatenate([stack(S[j][:80],'pre') for j in S if j!=k]),True)); thr=np.quantile(m.score(Fq(np.concatenate([stack(S[j][80:],'pre') for j in S if j!=k]),True)),0.99); test=recs
        sn=m.score(Fq(stack(test,'pre'),True)); At=stack(test,'att'); sa=m.score(Fq(At,True)) if len(At) else np.array([]); sm=m.score(Fq(stack(test,'mk'),True))
        res[k]=dict(level='application' if k in APPLVL else 'cloud',gap=float(np.median([r['gap'] for r in recs])),n_pre=int(len(sn)),n_att=int(len(sa)),auc_marker=auc(sn,sm),marker_recall=float((sm>thr).mean()),
                    auc_attack=auc(sn,sa),win_recall=float((sa>thr).mean()) if len(sa) else float('nan'),win_fpr=float((sn>thr).mean()))
    T3[mode]=res; a=np.array([r['auc_attack'] for r in res.values()]); a=a[~np.isnan(a)]
    print('\nTABLE 3 %s: marker AUC min %.3f | attack AUC median %.3f, <0.75 in %d of %d sets, >0.95 in %d'%(mode,min(r['auc_marker'] for r in res.values()),np.median(a),(a<0.75).sum(),len(a),(a>0.95).sum()))
    print('   '+'  '.join('%s %s'%(k.replace('CVE-',''),'n/a' if r['auc_attack']!=r['auc_attack'] else '%.2f'%r['auc_attack']) for k,r in res.items()))
R['table3']=T3
os.makedirs('results',exist_ok=True); json.dump(R,open('results/results_v2.json','w'),indent=1)
