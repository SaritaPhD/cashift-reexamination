"""Chooses the gate (model x prompt wording) on a labelled VALIDATION slice that precedes the test
period, then reports the chosen gate on the untouched test period. Detector: gated novelty.
  paper-1 split : vocabulary from benign windows of 0-60%, choose on 60-70%, test 70-100%
  standard split: choose with vocabulary 0-70% on 70-80%; then vocabulary 0-80%, test 80-100%
Candidates: 3 open models x (majority, prompt 1, 2, 3), plus the keyword list. BGL's level field is
shown for reference only (it is not available when the level is hidden)."""
import json, glob, os, numpy as np
W=100
def met(y,yh):
    tp=int((yh&(y==1)).sum()); fp=int((yh&(y==0)).sum()); fn=int((~yh&(y==1)).sum()); tn=int((~yh&(y==0)).sum())
    p=tp/(tp+fp) if tp+fp else 0.0; r=tp/(tp+fn) if tp+fn else 0.0; return dict(P=p,R=r,F1=2*p*r/(p+r) if p+r else 0.0,FPR=fp/max(fp+tn,1))
OUT={}
for ds in ['bgl','tb']:
    tid=np.load('parsed/%s_tid.npy'%ds); al=np.load('parsed/%s_alert.npy'%ds); n=len(tid)//W; tid=tid[:n*W].reshape(n,W); y=al[:n*W].reshape(n,W).any(1).astype(int); T=int(tid.max())+1
    def ev(gate,a,b,c):                                   # vocabulary from benign windows [0,a), evaluate on [b,c)
        tr=np.arange(int(n*a)); ben=tr[y[tr]==0]; te=np.arange(int(n*b),int(n*c)); v=np.zeros(T,bool); v[np.unique(tid[ben][gate[ben]])]=True
        return met(y[te],(gate[te]&~v[tid[te]]).sum(1)>=1)
    C={}
    for f in sorted(glob.glob('ratings/%s_*.json'%ds)):
        s=np.zeros(T,bool); s[np.array(json.load(open(f))['severe_templates'],int)]=True; C[os.path.basename(f)[len(ds)+1:-5]]=s[tid]
    res={}
    for name,g in C.items(): res[name]=dict(val_p1=ev(g,.6,.6,.7),test_p1=ev(g,.6,.7,1),val_std=ev(g,.7,.7,.8),test_std=ev(g,.8,.8,1))
    if ds=='bgl':
        lv=np.load('parsed/bgl_lvl.npy')[:n*W].reshape(n,W); g=(lv==4)|(lv==5); res['LEVEL FIELD (reference)']=dict(val_p1=ev(g,.6,.6,.7),test_p1=ev(g,.6,.7,1),val_std=ev(g,.7,.7,.8),test_std=ev(g,.8,.8,1))
    cand=[k for k in res if 'LEVEL' not in k]
    pick_p1=max(cand,key=lambda k:res[k]['val_p1']['F1']); pick_std=max(cand,key=lambda k:res[k]['val_std']['F1'])
    OUT[ds]=dict(candidates=res,chosen_paper1=pick_p1,chosen_standard=pick_std)
    print('\n%s | validation windows: paper-1 %d anomalous of %d, standard %d of %d'%(ds,y[int(n*.6):int(n*.7)].sum(),int(n*.7)-int(n*.6),y[int(n*.7):int(n*.8)].sum(),int(n*.8)-int(n*.7)))
    print('   %-32s | paper-1: val F1  test F1 (P/R) | standard: val F1  test F1 (P/R)'%'gate')
    for k,r in sorted(res.items(),key=lambda kv:-kv[1]['val_p1']['F1']):
        print('   %-32s |   %.3f   %.3f (%.2f/%.2f)      |   %.3f   %.3f (%.2f/%.2f) %s'%(k,r['val_p1']['F1'],r['test_p1']['F1'],r['test_p1']['P'],r['test_p1']['R'],r['val_std']['F1'],r['test_std']['F1'],r['test_std']['P'],r['test_std']['R'],
              ('<- chosen paper-1' if k==pick_p1 else '')+(' <- chosen standard' if k==pick_std else '')))
json.dump(OUT,open('results_gate_selection.json','w'),indent=1)
