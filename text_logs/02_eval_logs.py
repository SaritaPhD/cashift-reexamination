"""Semantic gating on BGL and Thunderbird with the paper-1 Drain templates (20 Nov 2026).

Units as in paper 1: non-overlapping 100-line windows over parsed lines, anomalous iff any line
carries an alert tag. Chronological splits: 'standard' = first 80% train, last 20% test (Le & Zhang
ICSE 2022; LogLLM); 'paper-1' = first 60% train, last 30% test.

A line is GATED when its event type is rated severe. Source of the rating:
  level    BGL's own level field (FATAL or FAILURE)
  <file>   a JSON {"severe_templates": [template ids]} produced by a language model that sees only
           the template text (03 notebook); works for logs with no level field
Detectors (all fixed in advance; no threshold is tuned on test data)
  gate-any       flag if the window has at least one gated line
  gate-count     flag if gated lines > 99th percentile of that count over benign training windows
  gated-novelty  flag if a gated line has a template absent from the gated lines of benign training windows
  ... (no labels) same, vocabulary from ALL training windows
  novelty        control without the gate: any template absent from benign training windows

  python3 02_eval_logs.py bgl level
  python3 02_eval_logs.py tb  ratings/tb_ratings.json
"""
import sys, json, numpy as np
name,src=sys.argv[1],sys.argv[2]; W=100
tid=np.load('parsed/%s_tid.npy'%name); al=np.load('parsed/%s_alert.npy'%name); n=len(tid)//W
tid=tid[:n*W].reshape(n,W); y=al[:n*W].reshape(n,W).any(1).astype(int); T=int(tid.max())+1
if src=='level':
    lv=np.load('parsed/%s_lvl.npy'%name)[:n*W].reshape(n,W); gate=(lv==4)|(lv==5)
else:
    sev=np.zeros(T,bool); sev[np.array(json.load(open(src))['severe_templates'],int)]=True; gate=sev[tid]
def met(y,yh):
    tp=int((yh&(y==1)).sum()); fp=int((yh&(y==0)).sum()); fn=int((~yh&(y==1)).sum()); tn=int((~yh&(y==0)).sum())
    p=tp/(tp+fp) if tp+fp else 0.0; r=tp/(tp+fn) if tp+fn else 0.0; f=2*p*r/(p+r) if p+r else 0.0
    return dict(P=p,R=r,F1=f,FPR=fp/max(fp+tn,1))
def ap(y,s):
    o=np.argsort(-s,kind='stable'); y=y[o]; s=s[o]; tp=np.cumsum(y); k=np.arange(1,len(y)+1); last=np.r_[s[1:]!=s[:-1],True]
    return float(np.sum(np.diff(np.r_[0,(tp/y.sum())[last]])*(tp/k)[last]))
def vocab(rows,mask):
    v=np.zeros(T,bool); v[np.unique(tid[rows][mask[rows]])]=True; return v
OUT={'dataset':name,'gate_source':src,'windows':int(n),'anomalous':int(y.sum()),'templates':T,'gated_line_share':float(gate.mean())}
print('%s: %d windows, %d anomalous, %d templates, gated lines %.2f%% (source: %s)'%(name,n,y.sum(),T,100*gate.mean(),src))
cnt=gate.sum(1)
for split,a,b in [('standard 80/20',0.8,0.8),('paper-1 60/10/30',0.6,0.7)]:
    tr=np.arange(int(n*a)); te=np.arange(int(n*b),n); ben=tr[y[tr]==0]; yt=y[te]
    vb=vocab(ben,gate); va=vocab(tr,gate); allb=vocab(ben,np.ones_like(gate))
    thr=float(np.quantile(cnt[ben],0.99))
    nov_b=(gate[te]&~vb[tid[te]]).sum(1); nov_a=(gate[te]&~va[tid[te]]).sum(1); nov=(~allb[tid[te]]).sum(1)
    R={'gate-any':met(yt,cnt[te]>=1),'gate-count':met(yt,cnt[te]>thr),'gated-novelty':met(yt,nov_b>=1),'gated-novelty (no labels)':met(yt,nov_a>=1),'novelty (no gate)':met(yt,nov>=1)}
    R['gate-count']['threshold']=thr; R['gate-any']['PR_AUC']=ap(yt,cnt[te].astype(float)); R['gate-count']['PR_AUC']=R['gate-any']['PR_AUC']
    R['gated-novelty']['PR_AUC']=ap(yt,nov_b.astype(float)); R['gated-novelty (no labels)']['PR_AUC']=ap(yt,nov_a.astype(float)); R['novelty (no gate)']['PR_AUC']=ap(yt,nov.astype(float))
    OUT[split]=dict(test_windows=int(len(te)),test_anomalous=int(yt.sum()),benign_gated_templates=int(vb.sum()),results=R)
    print('\n== %s | test windows %d, anomalous %d | gated templates in benign training %d | gate-count threshold > %.0f'%(split,len(te),yt.sum(),vb.sum(),thr))
    for k,r in R.items(): print('   %-26s P %.3f  R %.3f  F1 %.3f  FPR %.4f  PR-AUC %.3f'%(k,r['P'],r['R'],r['F1'],r['FPR'],r['PR_AUC']))
tag=src if src=='level' else src.split('/')[-1].replace('.json','')
json.dump(OUT,open('results_%s_%s.json'%(name,tag),'w'),indent=1)
