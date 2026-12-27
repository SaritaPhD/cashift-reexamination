"""Evaluation A scored with the evaluation function of the released code, line for line.

`eval_metrics` in Benchmark/test_auto.py (lines 34-63 at commit b9917fe) inverts the scores of a
condition when its AUC is below 0.5, negates the threshold, and then, whenever the threshold is
negative, replaces recall by 1 - recall and precision by a closed formula ("Change calculation
algorithm", lines 53-58). This script applies that function to the saved scores of our AE and VAE
runs (60 Base training recordings, five seeds) and reports what each step does.
Writes results/released_metrics.json."""
import json, glob, os, numpy as np
C=['Base','App1','App2','Ver1','Ver2','Arch1','Arch2']
PUB={'VAE':[.9897,.9344,.9287,.9422,.8397,.6683,.6865],'AE':[.9409,.8970,.8973,.8123,.7733,.6140,.6261]}
def auc(neg,pos):
    s=np.r_[neg,pos]; r=s.argsort().argsort()+1.0; u,inv=np.unique(s,return_inverse=True); rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
def prf(y,p):
    tp=(p&(y==1)).sum(); fp=(p&(y==0)).sum(); pr=tp/max(tp+fp,1); rc=tp/(y==1).sum(); return pr,rc,2*pr*rc/(pr+rc+1e-50)
def eval_metrics(neg,pos,threshold=-1,rewrite=True):
    """the released function; rewrite=False leaves out lines 53-58"""
    y=np.r_[np.zeros(len(neg)),np.ones(len(pos))]; s=np.r_[neg,pos].astype(float); a=auc(s[y==0],s[y==1]); inverted=False
    if a<0.5: s=-s; a=auc(s[y==0],s[y==1]); threshold=-threshold if threshold!=-1 else threshold; inverted=True
    if threshold==-1:
        cand=[(prf(y,s>=t),t) for t in np.unique(s)]; (pr,rc,f),threshold=max(cand,key=lambda c:(c[0][2],-c[1]))     # best F1 on the labelled test set
    else: pr,rc,f=prf(y,s>threshold)
    rewritten=False
    if rewrite and threshold<0:
        pre=rc; rc=1-rc; pr=rc*100/((100-100*pre/max(pr,1e-300)+1e-50)+100*rc); f=2*pr*rc/(pr+rc+1e-50); rewritten=True
    return dict(auc=a,precision=float(pr),recall=float(rc),f1=float(f),threshold=float(threshold),inverted=inverted,rewritten=rewritten)
runs={}
for f in sorted(glob.glob('results/gpu_step2/item2_results.json')+glob.glob('results/gpu_step7/item2_seeds_results.json')):
    for k,v in json.load(open(f)).items():
        if isinstance(v,dict) and 'normal_scores' in v: runs[k if 'seed' in k else k+'_seed0']=v
OUT={'published':PUB,'runs':{}}
for m in ('AE','VAE'):
    F={True:[],False:[]}; flags=[]
    for k,v in sorted(runs.items()):
        if not k.startswith(m+'_'): continue
        att=np.array(v['published (whole attack recording)']['attack_scores']); row={}
        for rw in (True,False):
            base=eval_metrics(np.array(v['normal_scores']['Base']),att,rewrite=rw); r=[base]+[eval_metrics(np.array(v['normal_scores'][c]),att,base['threshold'],rewrite=rw) for c in C[1:]]
            F[rw].append([x['f1'] for x in r]); row['released' if rw else 'without_lines_53_58']=dict(zip(C,r))
        flags.append([row['released'][c]['rewritten'] for c in C]); OUT['runs'][k]=row
    OUT[m]=dict(seeds=len(F[True]),f1_released_mean=np.mean(F[True],0).tolist(),f1_released_sd=np.std(F[True],0).tolist(),f1_without_rewrite_mean=np.mean(F[False],0).tolist(),
                conditions_rewritten_in_every_seed=[c for i,c in enumerate(C) if all(fl[i] for fl in flags)],conditions_rewritten_in_any_seed=[c for i,c in enumerate(C) if any(fl[i] for fl in flags)])
    print(m,'released function   ',' '.join('%.3f'%x for x in OUT[m]['f1_released_mean']),'| sd max %.3f'%max(OUT[m]['f1_released_sd']),'| rewritten in',OUT[m]['conditions_rewritten_in_every_seed'])
    print(m,'without lines 53-58 ',' '.join('%.3f'%x for x in OUT[m]['f1_without_rewrite_mean'])); print(m,'published           ',' '.join('%.3f'%x for x in PUB[m]))
# what lines 53-58 return when, after inversion, the rule flags a single attack log and no normal log
# (that is, all other logs lie on the far side of the threshold), for several class mixes
ex={}
for P,N in [(100,100),(200,150),(10,1500),(200,3000)]:
    pre=1/P; pr=1.0; rc=1-pre; pr2=rc*100/((100-100*pre/pr+1e-50)+100*rc)
    ex['%d attack : %d normal'%(P,N)]=dict(f1_rewritten=2*pr2*rc/(pr2+rc),f1_of_flagging_every_log=2*P/(2*P+N))
OUT['near_total_flagging']=ex; print('lines 53-58 when one attack log is flagged after inversion:',{k:(round(v['f1_rewritten'],3),round(v['f1_of_flagging_every_log'],3)) for k,v in ex.items()})
json.dump(OUT,open('results/released_metrics.json','w'),indent=1)
