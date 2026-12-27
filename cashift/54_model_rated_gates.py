"""Gated novelty on CAShift with gate lists rated by open models (colab_step3) in place of the
hand-written list. Same rules as 51: types unseen in Base training recordings, flag if >= 1 per
0.5 s window. Needs the window cache written by 50/51 (re-run those first if it is missing)."""
import numpy as np, json, glob, os, pickle
V=json.load(open('event_vocabulary.json')); ENT=np.array(sorted(int(k) for k,e in V.items() if e['dir']=='>')); NAME=np.array([V[str(t)]['name'] for t in ENT])
VAL,TOTV,TEST,TOTT,ATT,TOTA,PRE,MK=pickle.load(open(os.path.expanduser('~/scratch/gate/windows.pkl'),'rb')); TRAIN,SEEN,RESET=pickle.load(open(os.path.expanduser('~/scratch/gate/train_reset.pkl'),'rb'))
HAND=json.load(open('../colab_step3/upload/syscalls.json'))['hand_list_20nov']; L={'hand-written list (20 Nov)':set(HAND)}
for f in sorted(glob.glob('../gating_logs/ratings/step3/ratings_*.json')):
    R=json.load(open(f)); d=R['tasks']['syscalls']; S=np.array(d['scores']); ids=np.array(d['ids']); tag=os.path.basename(f)[8:-5]
    L[tag+' majority']=set(ids[(S>0.5).sum(0)>=2])
    for i in range(3): L['%s prompt%d'%(tag,i+1)]=set(ids[S[i]>0.5])
L['all event types (no gate)']=set(NAME)
SETS=[a for a in ATT if sum(len(w) for w in ATT[a])>0]; OUT={}
print('%-34s %5s %6s | normal windows flagged: %s | PRE max | sets with window recall >=0.5 | macro seg recall'%('gate','names','novel',' '.join(TEST)))
for k,names in L.items():
    g=np.isin(NAME,list(names)); nov=g&~SEEN
    fpr={c:float((x.reshape(-1,len(ENT))[:,nov].sum(1)>0).mean()) for c,x in TEST.items()}
    rec={a:float((np.concatenate(ATT[a])[:,nov].sum(1)>0).mean()) for a in SETS}; seg={a:float(np.mean([bool((w[:25][:,nov].sum(1)>0).any()) for w in ATT[a] if len(w)])) for a in SETS}
    pre=max(float((PRE[a][:,nov].sum(1)>0).mean()) for a in SETS)
    OUT[k]=dict(n_names=len(names),names=sorted(names) if len(names)<80 else None,novel_types=int(nov.sum()),normal_fpr=fpr,max_pre_fpr=pre,window_recall=rec,segment_recall=seg)
    print('%-34s %5d %6d | %s | %.2f | %d | %.2f'%(k,len(names),nov.sum(),' '.join('%.3f'%v for v in fpr.values()),pre,sum(v>=0.5 for v in rec.values()),np.mean(list(seg.values()))))
for k in list(L)[1:]:
    if 'majority' in k: print('\n%s\n   on the hand list, rated No: %s\n   rated Yes, not on the hand list: %s'%(k,sorted(set(HAND)&set(NAME)-L[k]),sorted(L[k]-set(HAND))))
json.dump(OUT,open('results/model_rated_gates.json','w'),indent=1)
