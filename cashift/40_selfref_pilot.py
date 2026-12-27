"""Pilot: a training-free, self-referential detector.
Each 0.5 s window of a recording is compared with the SAME recording's own opening second
(0.5-1.5 s after the recording starts). No model is trained and nothing is learned from other
recordings, so a change of application, version or runtime cannot shift the reference.
Scores:  js    = Jensen-Shannon divergence between the window's event-name distribution and the reference
         novel = share of the window's events whose name does not occur in the reference
Negatives: windows from 2.0 s onward of normal recordings (all seven conditions).
Positives: 0.5 s windows of attack recordings between the authors' markers (0.3 s margins).
A single threshold is set on Base validation recordings and applied unchanged everywhere."""
import numpy as np, glob, os, json, gc
FN='features_v2_normal'; FA='features_v2_attack'
N={'Base':'wordpress-6-containerd-runc','App1':'jinja-2-containerd-runc','App2':'joomla-3-containerd-runc','Ver1':'wordpress-4-containerd-runc','Ver2':'wordpress-5-containerd-runc','Arch1':'wordpress-6-containerd-gvisor','Arch2':'wordpress-6-crio-runc'}
INTERNAL=[234,324,354,358]
def scores(ref,win):
    """ref: (V,) counts; win: (k,V) counts -> js (bits), novel share"""
    p=ref/max(ref.sum(),1); q=win/np.maximum(win.sum(1,keepdims=True),1); m=0.5*(p+q)
    with np.errstate(divide='ignore',invalid='ignore'):
        a=np.where(p>0,p*np.log2(p/m),0).sum(1); b=np.where(q>0,q*np.log2(q/m),0).sum(1)
    return 0.5*(a+b),(q*(ref==0)).sum(1)
def auc(neg,pos):
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
NORM={}
for k,v in N.items():
    d=np.load('%s/%s.npz'%(FN,v)); o=np.argsort(d['ids']); tb=d['tb'][o]; js=[];nv=[];rid=[]
    for i in range(len(tb)):
        t=tb[i].astype(np.float64); t[:,INTERNAL]=0; ref=t[1:3].sum(0); w=t[4:29]; w=w[w.sum(1)>50]
        if ref.sum()<50 or len(w)==0: continue
        a,b=scores(ref,w); js.append(a); nv.append(b); rid.append(np.full(len(a),i))
    NORM[k]=dict(js=np.concatenate(js),novel=np.concatenate(nv),rid=np.concatenate(rid),nrec=len(tb)); del tb,d; gc.collect()
ATT={}
for f in sorted(glob.glob(FA+'/C*.npz')):
    d=np.load(f); o=np.argsort(d['ids']); js=[];nv=[];mj=[];mn=[]
    for i in o:
        t=d['tb'][i].astype(np.float64); t[:,INTERNAL]=0; st=d['start'][i]; sp=d['stop'][i]; end=sp if sp==sp else d['dur'][i]-0.5
        ks=int(np.floor(st*10)); ke=int(np.floor(end*10)); ref=t[5:15].sum(0)
        if ref.sum()<50: continue
        w=np.array([t[x:x+5].sum(0) for x in range(ks+3,ke-3-5+1,5)]).reshape(-1,t.shape[1]); w=w[w.sum(1)>50] if len(w) else w
        if len(w): a,b=scores(ref,w); js.append(a); nv.append(b)
        a,b=scores(ref,t[ks-2:ks+3].sum(0)[None,:]); mj.append(a); mn.append(b)
    cat=lambda L: np.concatenate(L) if L else np.array([])
    ATT[os.path.basename(f)[:-4]]=dict(js=cat(js),novel=cat(nv),mjs=cat(mj),mnovel=cat(mn))
R={}
b=NORM['Base']; nb=b['nrec']; t_=nb-nb//10; ntr=int(t_*0.8); val=(b['rid']>=ntr)&(b['rid']<t_)
for sc in ('js','novel'):
    thr=np.quantile(b[sc][val],0.99); R[sc]={'threshold':float(thr),'fpr':{},'attack':{}}
    print('\n=== score: %s | threshold %.4f = 99th percentile of Base validation windows (no training anywhere)'%(sc,thr))
    row=[]
    for k,d in NORM.items():
        te=d['rid']>=d['nrec']-d['nrec']//10; fpr=float((d[sc][te]>thr).mean()); R[sc]['fpr'][k]=fpr; row.append('%s %.3f'%(k,fpr))
    print('   false-alarm rate per normal window, test recordings: '+'  '.join(row))
    allneg=np.concatenate([d[sc][d['rid']>=d['nrec']-d['nrec']//10] for d in NORM.values()])
    print('   %-15s %6s %8s %10s %12s'%('attack set','wins','recall','AUC','marker recall'))
    for a,d in ATT.items():
        if len(d[sc])==0:
            print('   %-15s %6d %8s %10s %12.3f'%(a,0,'n/a','n/a',(d['m'+sc]>thr).mean())); R[sc]['attack'][a]=dict(n=0,marker_recall=float((d['m'+sc]>thr).mean())); continue
        r=float((d[sc]>thr).mean()); u=auc(allneg,d[sc]); R[sc]['attack'][a]=dict(n=int(len(d[sc])),recall=r,auc=u,marker_recall=float((d['m'+sc]>thr).mean()))
        print('   %-15s %6d %8.3f %10.3f %12.3f'%(a,len(d[sc]),r,u,(d['m'+sc]>thr).mean()))
    v=[x['auc'] for x in R[sc]['attack'].values() if 'auc' in x]; rc=[x['recall'] for x in R[sc]['attack'].values() if 'recall' in x]
    print('   attack AUC vs normal windows of all seven conditions: median %.3f, <0.75 in %d of %d, >0.95 in %d | median recall %.3f'%(np.median(v),sum(x<0.75 for x in v),len(v),sum(x>0.95 for x in v),np.median(rc)))
json.dump(R,open('results/selfref_pilot.json','w'),indent=1)
