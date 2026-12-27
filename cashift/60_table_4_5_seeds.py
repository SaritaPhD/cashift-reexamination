"""Tables 4s and 5s: the authors' AE and VAE over five model seeds (seed 0 = results/gpu_step2,
seeds 1-4 = results/gpu_step7). Same recordings and logs in every seed; only the model seed changes."""
import json, numpy as np
A2=json.load(open('results/gpu_step2/item2_results.json')); A3=json.load(open('results/gpu_step2/item3_results.json'))
B2=json.load(open('results/gpu_step7/item2_seeds_results.json')); B3=json.load(open('results/gpu_step7/item3_seeds_results.json'))
c2=json.load(open('results/gpu_step2/run_config.json')); c7=json.load(open('results/gpu_step7/run_config.json'))
print('step 7 config:',c7); print('same data settings:',all(c2[k]==c7[k] for k in ['N_TRAIN_REC','N_TEST_REC','ATT_FULL','ATT_WINDOWS','SEED','chunks_embedded']))
print('runs:',sorted(B2),'| item 3 seeds:',sorted(B3))
C=['Base','App1','App2','Ver1','Ver2','Arch1','Arch2']; mr=lambda v: '%.3f (%.3f-%.3f)'%(np.mean(v),min(v),max(v)); mr2=lambda v: '%+.2f (%+.2f to %+.2f)'%(np.mean(v),min(v),max(v))
V=['published (whole attack recording)','equalised, random position','equalised, contains the attack']; WN='whole normal recordings vs whole attack recordings (AUC per condition)'
L=['\n## Table 4s. Table 4 over five model seeds (seed 0 = step 2, seeds 1-4 = step 7; mean and range)\n','Same recordings, logs and settings as Table 4; only the seed of model initialisation and training changes.\n',
'| Model | Test | Seeds | F1 Base | AUC Base | F1 range over the six shifted conditions (seed means) | Rank correlation of score with log length | Seeds in which the score had to be flipped |','|---|---|---|---|---|---|---|---|']
OUT={}
for m in ('AE','VAE'):
    runs=[A2[m]]+[B2[k] for k in sorted(B2) if k.startswith(m+'_seed')]
    for v in V:
        rows=[r[v] for r in runs]; sh=[np.mean([x[c]['f1'] for x in rows]) for c in C[1:]]
        OUT['%s|%s'%(m,v)]=dict(f1_base=[x['Base']['f1'] for x in rows],auc_base=[x['Base']['auc'] for x in rows],corr=[x['spearman_score_vs_log_length'] for x in rows],flipped=int(sum(x['score_flipped'] for x in rows)),f1_shift_means={c:float(s) for c,s in zip(C[1:],sh)})
        L.append('| %s | %s | %d | %s | %s | %.3f-%.3f | %s | %d |'%(m,v,len(rows),mr([x['Base']['f1'] for x in rows]),mr([x['Base']['auc'] for x in rows]),min(sh),max(sh),mr2([x['spearman_score_vs_log_length'] for x in rows]),sum(x['score_flipped'] for x in rows)))
    wn=[[r[WN][c] for c in C] for r in runs]; OUT['%s|whole_normal_auc'%m]=[float(np.mean(x)) for x in np.array(wn).T]
    L.append('| %s | whole normal vs whole attack recordings (AUC, should be 1.0 if attacks scored higher) | %d | - | %s | - | - | - |'%(m,len(runs),mr([x[0] for x in wn])))
L+=['\n## Table 5s. Table 5 over five model seeds (80-event chunks; attack vs pre-attack chunks)\n','| Model | Training | Seeds | Attack AUC, median over sets | Sets below 0.75 | Sets above 0.95 | Marker AUC, median over sets |','|---|---|---|---|---|---|---|']
runs3=[A3]+[B3[k] for k in sorted(B3)]
for m in ('AE','VAE','PCA'):
    for mode in ('same_set','held_out_set'):
        med=[];lo=[];hi=[];mk=[]
        for r in runs3:
            v=np.array([x[m]['auc_attack'] for x in r[mode].values() if m in x]); v=v[~np.isnan(v)]; k=np.array([x[m]['auc_marker'] for x in r[mode].values() if m in x]); k=k[~np.isnan(k)]
            med.append(float(np.median(v))); lo.append(int((v<0.75).sum())); hi.append(int((v>0.95).sum())); mk.append(float(np.median(k))); n=len(v)
        OUT['%s|%s'%(m,mode)]=dict(median_auc=med,below=lo,above=hi,marker=mk,sets=n)
        L.append('| %s | %s | %d | %s | %d-%d of %d | %d-%d | %s |'%(m if m!='PCA' else 'PCA on the same vectors',mode.replace('_',' '),len(runs3),mr(med),min(lo),max(lo),n,min(hi),max(hi),mr(mk)))
json.dump(OUT,open('results/gpu_step7/summary_five_seeds.json','w'),indent=1)
t=open('TABLES.md').read(); i=t.find('\n## Table 4s.'); t=t[:i] if i>=0 else t.rstrip('\n')+'\n'
open('TABLES.md','w').write(t+'\n'.join(L)+'\n'); print('\n'.join(L[2:]))
