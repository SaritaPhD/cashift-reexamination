"""Additional analyses (December 2026). CPU only; uses existing result and feature files.
 1 evaluation A in all seven conditions for every model, beside the F1 values published in the CAShift paper (its Table 4)
 2 sequence models scored by error rate instead of error count
 3 how often a random equal-length slice of an attack recording overlaps the marker interval
 4 margin 0.3 s against 0.5 s on the same attack sets
 5 LID-DS length rule with the threshold taken from training normals only
 6 recordings per CAShift set
 7 file and line of each statement about the released CAShift code"""
import json, glob, os, re, zipfile, pickle, numpy as np
P=os.path.expandvars('$HOME/mnt/paper_2_idea'); J=lambda p: json.load(open(os.path.join(P,p))); C=['Base','App1','App2','Ver1','Ver2','Arch1','Arch2']; OUT={}
PUB={'DeepLog':[.9483,.7965,.7265,.7212,.8705,.6998,.6730],'LogAnomaly':[.9535,.7748,.6991,.7238,.9299,.7468,.7194],'CHIDS':[.7699,.7256,.6565,.7555,.7602,.6682,.6660],'PLELog':[.9718,.7780,.7075,.7333,.8967,.7358,.7229],
     'SemPCA':[.9578,.7832,.7138,.7814,.9027,.7454,.7393],'LogAD':[.9563,.7759,.7988,.7920,.8382,.6198,.6331],'AE':[.9409,.8970,.8973,.8123,.7733,.6140,.6261],'VAE':[.9897,.9344,.9287,.9422,.8397,.6683,.6865]}
s7=J('cashift_study/results/gpu_step7/summary_five_seeds.json'); s5=J('cashift_study/results/gpu_step5/baselines_results.json')['results']; s6=J('cashift_study/results/gpu_step6/baselines_seeds_results.json')['results']; sp=J('cashift_study/results/sempca_results.json')
KA='A_as_published_whole_attack_recordings'; KB='B_equalised_random_slice'; A7='published (whole attack recording)'
seq=lambda m,score,key,met: [float(np.mean([s5[m][score][key][c][met]]+[s6[k][score][key][c][met] for k in s6 if k.startswith(m+'_')])) for c in C]
ours={'VAE':[float(np.mean(s7['VAE|'+A7]['f1_base']))]+[s7['VAE|'+A7]['f1_shift_means'][c] for c in C[1:]],'AE':[float(np.mean(s7['AE|'+A7]['f1_base']))]+[s7['AE|'+A7]['f1_shift_means'][c] for c in C[1:]],
      'DeepLog':seq('deeplog','miss_count',KA,'f1'),'LogAnomaly':seq('loganomaly','miss_count',KA,'f1'),'SemPCA':[sp['A_B']['sum']['A. As published']['f1'][c][0] for c in C]}
OUT['evalA']={'conditions':C,'published':PUB,'ours':ours}
OUT['error_rate']={m:{'A_f1':seq(k,'miss_rate',KA,'f1'),'A_auc':seq(k,'miss_rate',KA,'auc'),'B_random_auc':seq(k,'miss_rate',KB,'auc'),'A_corr':float(np.mean([s5[k]['miss_rate'][KA]['spearman_score_vs_length']]+[s6[x]['miss_rate'][KA]['spearman_score_vs_length'] for x in s6 if x.startswith(k+'_')]))} for m,k in [('DeepLog','deeplog'),('LogAnomaly','loganomaly')]}
print('1. evaluation A, F1 ours / published'); [print('   %-11s'%m,' '.join('%.3f/%.3f'%(a,b) for a,b in zip(ours[m],PUB[m]))) for m in ours]
print('2. error-rate score:',{m:{k:([round(x,3) for x in v] if isinstance(v,list) else round(v,2)) for k,v in d.items()} for m,d in OUT['error_rate'].items()})
# 3 overlap of random slices with the marker interval (first 10 recordings per set, 200 draws each)
rng=np.random.default_rng(0); mk=J('colab_data/attack_markers.json'); ov=[]; frac=[]
for a in sorted(mk):
    d=np.load(os.path.join(P,'colab_data','attacks',a+'.npz')); off=d['offsets']; ms=d['ms']
    for i in range(min(10,len(off)-1)):
        m=ms[off[i]:off[i+1]].astype(np.int64); n=len(m); j=mk[a]['ids'].index(int(d['ids'][i])); st=mk[a]['start'][j]; sp_=mk[a]['stop'][j]; sp_=mk[a]['dur'][j] if (sp_ is None or sp_!=sp_) else sp_
        i0=int(np.searchsorted(m,st*1000)); i1=int(np.searchsorted(m,sp_*1000))
        for _ in range(200):
            L=min(int(rng.integers(5000,15001)),n); s=int(rng.integers(0,n-L+1)); o=max(0,min(s+L,i1)-max(s,i0)); ov.append(o>0); frac.append(o/L)
OUT['random_slice_overlap']=dict(share_overlapping=float(np.mean(ov)),median_fraction_of_slice_inside_interval=float(np.median(frac)),draws=len(ov))
print('3. random slices that overlap the marker interval: %.1f%% ; median share of the slice inside it: %.1f%%'%(100*np.mean(ov),100*np.median(frac)))
# 4 margins on the same sets (gated novelty, frozen gate, 0.5 s windows)
V=json.load(open('event_vocabulary.json')); ENT=np.array(sorted(int(k) for k,e in V.items() if e['dir']=='>')); NAME=np.array([V[str(t)]['name'] for t in ENT])
_,SEEN,_=pickle.load(open(os.path.expanduser('~/scratch/gate/train_reset.pkl'),'rb')); nov=np.isin(NAME,J('lidds_study/frozen_gate.json')['gate'])&~SEEN; rec={0.3:{},0.5:{}}
for f in sorted(glob.glob('features_v2_attack/C*.npz')):
    d=np.load(f); a=os.path.basename(f)[:-4]; tb=d['tb'][:,:,ENT][:,:,nov].sum(2)
    for mg in rec:
        m=int(round(mg*10)); w=[]
        for i in range(len(d['start'])):
            sp_=d['stop'][i]; end=sp_ if sp_==sp_ else d['dur'][i]-0.5; ks=int(np.floor(d['start'][i]*10)); ke=int(np.floor(end*10)); w+=[tb[i,x:x+5].sum()>0 for x in range(ks+m,ke-m-5+1,5)]
        if w: rec[mg][a]=float(np.mean(w))
common=sorted(set(rec[0.3])&set(rec[0.5])); OUT['margin_like_for_like']=dict(common_sets=common,recall_03={a:rec[0.3][a] for a in common},recall_05={a:rec[0.5][a] for a in common},sets_ge_half_03=int(sum(rec[0.3][a]>=0.5 for a in common)),sets_ge_half_05=int(sum(rec[0.5][a]>=0.5 for a in common)),dropped=sorted(set(rec[0.3])-set(rec[0.5])))
print('4. same %d sets: window recall >= 0.5 in %d sets at 0.3 s margin, %d at 0.5 s | sets lost at 0.5 s: %s'%(len(common),OUT['margin_like_for_like']['sets_ge_half_03'],OUT['margin_like_for_like']['sets_ge_half_05'],OUT['margin_like_for_like']['dropped']))
# 5 LID-DS: flag a test recording shorter than the shortest training normal recording
L5={}
for f in sorted(glob.glob(os.path.join(P,'lidds_study','features','*.json'))):
    R=json.load(open(f)); du=lambda r:(r['t_last']-r['t_first'])/1e9; tr=[du(r) for r in R.values() if r['split']=='training' and r['t_first']]; thr=min(tr)
    n=[du(r) for r in R.values() if r['split']=='test' and r['sub']=='normal' and r['t_first']]; a=[du(r) for r in R.values() if r['split']=='test' and r['sub']=='normal_and_attack' and r['t_first']]
    L5[os.path.basename(f)[:-5]]=dict(threshold=thr,recall=float(np.mean(np.array(a)<thr)),fpr=float(np.mean(np.array(n)<thr)))
for v in L5.values(): v['balanced_accuracy']=0.5*(v['recall']+1-v['fpr'])
OUT['lidds_train_threshold']=L5; print('5. LID-DS, threshold from training normals: balanced accuracy >= 0.995 in %d of %d scenarios; lowest %.3f; normal test recordings flagged in total: %.4f'%(sum(v['balanced_accuracy']>=0.995 for v in L5.values()),len(L5),min(v['balanced_accuracy'] for v in L5.values()),np.mean([v['fpr'] for v in L5.values()])))
# 6 recordings per set
OUT['recordings']={'normal':{os.path.basename(f)[:-4]:int(len(np.load(f)['ids'])) for f in sorted(glob.glob('features_v2_normal/*.npz'))},'attack':{os.path.basename(f)[:-4]:int(len(np.load(f)['ids'])) for f in sorted(glob.glob('features_v2_attack/*.npz'))}}
print('6. normal recordings per set:',OUT['recordings']['normal'],'| attack sets:',len(OUT['recordings']['attack']),'x',set(OUT['recordings']['attack'].values()))
# 7 code evidence
z=zipfile.ZipFile(os.path.join(P,'CAShift-master.zip')); EV=[]
def find(path,pat,claim):
    t=z.read('CAShift-master/'+path).decode('utf8','ignore').splitlines()
    hits=[(i+1,l.strip()) for i,l in enumerate(t) if re.search(pat,l)]
    EV.append(dict(claim=claim,file=path,lines=[h[0] for h in hits[:4]],text=hits[0][1][:110] if hits else 'NOT FOUND'))
find('Dataset/record/record.sh',r'-M \$RECORD_TIME|RECORD_TIME=','normal captures have a fixed time limit')
find('Dataset/attack/application/CVE-2017-8917/attack.sh',r'sysdig .*-w ','attack captures are started without a time limit')
find('Dataset/attack/application/CVE-2017-8917/attack.sh',r"logger 'Attack St",'start and stop markers written with kubectl exec')
find('Dataset/attack/application/CVE-2017-8917/attack.sh',r"tmux send -t 'record' 'C-c'",'attack capture stopped by the script after the stop marker')
find('Dataset/attack/application/CVE-2017-8917/exploit.py',r"minikube', *'service'",'helper call inside the exploit script')
for pat,claim in [(r'10000','training logs of 10,000 events'),(r'randint\(|5000|15000','normal test logs of random length 5,000-15,000 events')]:
    for cand in [n[len('CAShift-master/'):] for n in z.namelist() if n.endswith('parse_dataset.py')]: find(cand,pat,claim)
for cand in [n[len('CAShift-master/'):] for n in z.namelist() if n.endswith('model.py')]: find(cand,r'torch\.sum\(','divergence term summed, not averaged')
for cand in [n[len('CAShift-master/'):] for n in z.namelist() if n.endswith(('main.py','test_auto.py'))]:
    find(cand,r'best.*f1|f1.*best|max.*f1|argmax','threshold that maximises F1 on the labelled test set'); find(cand,r'auc *< *0\.5|1 *- *auc|-scores|\* *-1','score sign flipped when test AUC is below 0.5')
OUT['code_evidence']=EV; print('7. code evidence:'); [print('   %-62s %-40s lines %s | %s'%(e['claim'][:62],e['file'][-40:],e['lines'],e['text'][:70])) for e in EV]
json.dump(OUT,open('results/review_analyses.json','w'),indent=1)
