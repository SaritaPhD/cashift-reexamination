"""Table 8 with five seeds: seed 0 from results/gpu_step5, seeds 1-4 from results/gpu_step6. Mean and range over seeds."""
import json, numpy as np
A=json.load(open('results/gpu_step5/baselines_results.json')); B=json.load(open('results/gpu_step6/baselines_seeds_results.json'))
print('step 6 errors:',list(B['errors']),'| runs:',sorted(B['results']))
same=all(A['config'][k]==B['config'][k] for k in ['N_TRAIN_REC','N_VAL_REC','N_TEST_REC','ATT','MAX_TRAIN_WINDOWS','EPOCHS','WINDOW','HIDDEN','LAYERS','CANDIDATES','BATCH','LR','classes','logdeep_commit']); print('same settings and code as step 5:',same)
C=['Base','App1','App2','Ver1','Ver2','Arch1','Arch2']; NAME={'deeplog':'DeepLog','loganomaly':'LogAnomaly'}
RUNS={m:[A['results'][m]]+[B['results'][k] for k in sorted(B['results']) if k.startswith(m+'_seed')] for m in NAME}
mr=lambda v: '%.3f (%.3f-%.3f)'%(np.mean(v),min(v),max(v)); mr2=lambda v: '%.2f (%.2f-%.2f)'%(np.mean(v),min(v),max(v))
LAB=[('A_as_published_whole_attack_recordings','A. As published'),('B_equalised_slice_containing_attack_start','B. Equalised, slice with attack start'),('B_equalised_random_slice','B. Equalised, random slice')]
L=['\n## Table 8s. Table 8 over five seeds (seed 0 = step 5, seeds 1-4 = step 6; mean and range)\n','Same code, settings and data as Table 8; only the random seed changes (model initialisation, training subsample, and the random slices of the evaluation).\n',
'**Whole logs, score = number of wrong predictions**\n','| Model | Test | Seeds | F1 Base | F1 lowest shifted condition | AUC Base | AUC App1 | AUC App2 | Correlation of score with log length |','|---|---|---|---|---|---|---|---|---|']
OUT={}
for m,rs in RUNS.items():
    for key,lab in LAB:
        d=[r['miss_count'][key] for r in rs]
        row=dict(seeds=len(rs),f1_base=[x['Base']['f1'] for x in d],f1_min_shift=[min(x[c]['f1'] for c in C[1:]) for x in d],auc_base=[x['Base']['auc'] for x in d],auc_app1=[x['App1']['auc'] for x in d],auc_app2=[x['App2']['auc'] for x in d],corr=[x['spearman_score_vs_length'] for x in d]); OUT['%s|%s'%(m,key)]=row
        L.append('| %s | %s | %d | %s | %s | %s | %s | %s | %s |'%(NAME[m],lab,len(rs),mr(row['f1_base']),mr(row['f1_min_shift']),mr2(row['auc_base']),mr2(row['auc_app1']),mr2(row['auc_app2']),mr2(row['corr'])))
L+=['\n**Corrected 0.5 s windows, score = share of wrong predictions**\n','| Model | Seeds | Normal windows flagged, Base | Normal windows flagged, highest shifted condition | Pre-attack windows flagged (median over sets) | AUC attack vs pre-attack, median over sets | Sets below 0.75 (of 16) | Sets above 0.95 |','|---|---|---|---|---|---|---|---|']
for m,rs in RUNS.items():
    d=[r['C_corrected_windows']['miss_rate'] for r in rs]
    row=dict(fpr_base=[x['normal_fpr']['Base'] for x in d],fpr_max=[max(x['normal_fpr'][c] for c in C[1:]) for x in d],pre=[float(np.median([v['pre_fpr'] for v in x['attack'].values()])) for x in d],auc=[float(np.median([v['auc'] for v in x['attack'].values()])) for x in d],below=[sum(v['auc']<0.75 for v in x['attack'].values()) for x in d],above=[sum(v['auc']>0.95 for v in x['attack'].values()) for x in d],above_sets=sorted({a for x in d for a,v in x['attack'].items() if v['auc']>0.95})); OUT['%s|C'%m]=row
    L.append('| %s | %d | %s | %s | %s | %s | %d-%d | %d-%d (%s) |'%(NAME[m],len(rs),mr(row['fpr_base']),mr(row['fpr_max']),mr2(row['pre']),mr(row['auc']),min(row['below']),max(row['below']),min(row['above']),max(row['above']),', '.join(row['above_sets'])))
json.dump(OUT,open('results/gpu_step6/summary_five_seeds.json','w'),indent=1)
t=open('TABLES.md').read(); i=t.find('\n## Table 8s.'); t=t[:i] if i>=0 else t.rstrip('\n')+'\n'
open('TABLES.md','w').write(t+'\n'.join(L)+'\n'); print('\n'.join(L[3:]))
