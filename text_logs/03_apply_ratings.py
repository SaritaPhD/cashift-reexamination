"""Turns the open-model answers (colab_step3) into gates and evaluates them with 02_eval_logs.py.
Gate fixed in advance: a template is severe when at least 2 of the 3 prompt wordings give P(Yes) > 0.5.
Primary model = first in the notebook's list (Qwen2.5-7B-Instruct). Single prompts are reported as sensitivity."""
import json, glob, os, subprocess, sys, numpy as np
RAT={os.path.basename(f)[8:-5]:json.load(open(f)) for f in sorted(glob.glob('ratings/step3/ratings_*.json'))}
rows=[]
for ds in ['bgl','tb']:
    tid=np.load('parsed/%s_tid.npy'%ds); T=int(tid.max())+1; cnt=np.bincount(tid,minlength=T)
    lvl=None
    if ds=='bgl':
        lv=np.load('parsed/bgl_lvl.npy'); fat=np.bincount(tid[(lv==4)|(lv==5)],minlength=T); lvl=(fat/np.maximum(cnt,1))>0.5
    for tag,R in RAT.items():
        d=R['tasks'][ds]; ids=np.array(d['ids']); S=np.array(d['scores'])          # prompts x items
        variants={'majority':(S>0.5).sum(0)>=2,'prompt1':S[0]>0.5,'prompt2':S[1]>0.5,'prompt3':S[2]>0.5}
        for v,m in variants.items():
            f='ratings/%s_%s_%s.json'%(ds,tag,v); json.dump({'source':'%s, %s'%(R['model'],v),'severe_templates':[int(x) for x in ids[m]]},open(f,'w'))
            subprocess.run([sys.executable,'02_eval_logs.py',ds,f],stdout=subprocess.DEVNULL,check=True)
            E=json.load(open('results_%s_%s.json'%(ds,os.path.basename(f)[:-5])))
            row=dict(ds=ds,model=tag,variant=v,n_severe=int(m.sum()),mass=float(np.mean(d['yes_no_mass_mean'])))
            if lvl is not None:
                sev=np.zeros(T,bool); sev[ids[m]]=True; a=sev; b=lvl; po=(a==b).mean(); pe=a.mean()*b.mean()+(1-a.mean())*(1-b.mean()); row['kappa_vs_level']=float((po-pe)/(1-pe))
                row['fatal_lines_gated']=float(cnt[sev&lvl].sum()/max(cnt[lvl].sum(),1))
            for sp in ['standard 80/20','paper-1 60/10/30']:
                r=E[sp]['results']; row[sp]={k:dict(F1=r[k]['F1'],P=r[k]['P'],R=r[k]['R'],FPR=r[k]['FPR'],PR_AUC=r[k]['PR_AUC']) for k in ['gate-any','gated-novelty','gated-novelty (no labels)']}
            rows.append(row)
json.dump(rows,open('results_open_model_gates.json','w'),indent=1)
print('%-4s %-22s %-8s %6s %5s | %-26s | %-26s | %s'%('data','model','gate','severe','mass','80/20: novelty F1 (P/R)','60/10/30: novelty F1 (P/R)','no-labels F1 80/20, 60/30 | kappa vs level field'))
for r in rows:
    a=r['standard 80/20']; b=r['paper-1 60/10/30']
    print('%-4s %-22s %-8s %6d %5.2f | %.3f (%.2f/%.2f) AP %.2f     | %.3f (%.2f/%.2f) AP %.2f     | %.3f %.3f | %s'%(r['ds'],r['model'],r['variant'],r['n_severe'],r['mass'],a['gated-novelty']['F1'],a['gated-novelty']['P'],a['gated-novelty']['R'],a['gated-novelty']['PR_AUC'],
        b['gated-novelty']['F1'],b['gated-novelty']['P'],b['gated-novelty']['R'],b['gated-novelty']['PR_AUC'],a['gated-novelty (no labels)']['F1'],b['gated-novelty (no labels)']['F1'],('%.2f, FATAL lines covered %.2f'%(r['kappa_vs_level'],r['fatal_lines_gated'])) if 'kappa_vs_level' in r else ''))
