"""Semantic gating on CAShift, evaluated under rules fixed before the run (20 Nov 2026).

Score of a 0.5 s window = number of ENTER events whose name is on a fixed list of process,
privilege, namespace and kernel-control calls (GATE below; identical to 42_gated_pilot.py).
No model is trained. Threshold = 99th percentile of the score over Base validation windows,
applied unchanged to all seven conditions and all 20 attack sets.

Negatives: windows from 2.0 s on of normal test recordings (last 10% of each set).
Positives: windows between the authors' markers of attack recordings, 0.3 s margins.

Outputs
 A. per-condition false-alarm rate per window
 B. per-attack-set window recall and AUC
 C. length-matched segment measure: a segment is n consecutive windows, flagged if any window is
    over the threshold. Attack segment = the attack interval of one recording (first 25 windows at
    most). Normal segments = every run of n consecutive windows inside a normal test recording, with
    n matched recording by recording to the attack set. F1 at the paper's mix 200 attack : 150 normal.
 D. controls: (i) count of ALL events, same threshold rule; (ii) 1000 random lists with the same
    number of event types; (iii) each category removed in turn.
"""
import numpy as np, glob, os, json, gc
rng=np.random.default_rng(0)
V=json.load(open('event_vocabulary.json'))
GATE={'process':['execve','execveat','clone','clone3','fork','vfork'],
      'privilege':['setuid','setgid','setresuid','setresgid','setreuid','setregid','setgroups','capset','keyctl','seccomp'],
      'namespace':['setns','unshare','mount','umount','umount2','chroot','pivot_root'],
      'kernel':['ptrace','init_module','finit_module','bpf','perf_event_open','userfaultfd']}
ENT=np.array(sorted(int(k) for k,e in V.items() if e['dir']=='>'))            # all enter-event tokens
col={t:i for i,t in enumerate(ENT)}
def cols(names): return np.array(sorted(col[int(k)] for k,e in V.items() if e['dir']=='>' and e['name'] in names))
ALLN={n for L in GATE.values() for n in L}; G=cols(ALLN)
N={'Base':'wordpress-6-containerd-runc','App1':'jinja-2-containerd-runc','App2':'joomla-3-containerd-runc','Ver1':'wordpress-4-containerd-runc','Ver2':'wordpress-5-containerd-runc','Arch1':'wordpress-6-containerd-gvisor','Arch2':'wordpress-6-crio-runc'}
def auc(neg,pos):
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
import pickle,sys
CACHE=os.path.expanduser('~/scratch/gate/windows.pkl')
if os.path.exists(CACHE):
    VAL,TOTV,TEST,TOTT,ATT,TOTA,PRE,MK=pickle.load(open(CACHE,'rb'))
else:
    # ---------- normal windows: (recordings, 25 windows, enter tokens) and total event count
    VAL=None; TEST={}; TOTV=None; TOTT={}
    for k,v in N.items():
        d=np.load('features_v2_normal/%s.npz'%v); o=np.argsort(d['ids'])[5:]; n=len(o); a=int((n-n//10)*0.8); b=n-n//10
        if k=='Base':
            x=d['tb'][o[a:b]][:,4:29]; VAL=x[:,:,ENT].astype(np.float32); TOTV=x.sum(2).astype(np.float64)
        x=d['tb'][o[b:]][:,4:29]; TEST[k]=x[:,:,ENT].astype(np.float32); TOTT[k]=x.sum(2).astype(np.float64); del d,x; gc.collect()
    # ---------- attack windows
    ATT={}; TOTA={}; PRE={}; MK={}
    for f in sorted(glob.glob('features_v2_attack/C*.npz')):
        d=np.load(f); o=np.argsort(d['ids']); name=os.path.basename(f)[:-4]; W=[];T=[];P=[];M=[]
        for i in o:
            t=d['tb'][i]; st=d['start'][i]; sp=d['stop'][i]; end=sp if sp==sp else d['dur'][i]-0.5; ks=int(np.floor(st*10)); ke=int(np.floor(end*10))
            w=[t[x:x+5].sum(0) for x in range(ks+3,ke-3-5+1,5)]
            W.append(np.array([u[ENT] for u in w],np.float32).reshape(-1,len(ENT))); T.append(np.array([u.sum() for u in w],float))
            P+= [t[x:x+5][:,ENT].sum(0) for x in range(3,ks-3-5+1,5)]; M.append(t[ks-2:ks+3][:,ENT].sum(0))
        ATT[name]=W; TOTA[name]=T; PRE[name]=np.array(P,np.float32).reshape(-1,len(ENT)); MK[name]=np.array(M,np.float32); del d; gc.collect()
    try: pickle.dump((VAL,TOTV,TEST,TOTT,ATT,TOTA,PRE,MK),open(CACHE,'wb'),protocol=4)
    except Exception as e: print('cache not written',e)
    if '--cache-only' in sys.argv: sys.exit()
SETS=[a for a in ATT if sum(len(w) for w in ATT[a])>0]
def run(sc_val,sc_test,sc_att,fast=False):
    """sc_val: 2-D array; sc_test: dict cond->2-D (rec, 25); sc_att: dict set->list of 1-D arrays."""
    thr=float(np.quantile(sc_val.ravel(),0.99)); R=dict(threshold=thr,fpr={},attack={},segment={})
    for k,x in sc_test.items(): R['fpr'][k]=float((x>thr).mean())
    allneg=np.concatenate([x.ravel() for x in sc_test.values()])
    segf={}                                                     # condition -> array over n=1..25
    for k,x in sc_test.items():
        fl=(x>thr); segf[k]=np.array([np.mean([fl[:,s:s+n].any(1).mean() for s in range(25-n+1)]) for n in range(1,26)])
    for a,L in sc_att.items():
        w=np.concatenate(L) if len(L) else np.zeros(0); ns=np.array([min(len(x),25) for x in L]); has=ns>0
        if has.sum()==0: continue
        flag=np.array([bool((x[:25]>thr).any()) for x in L])[has]; rec=float(flag.mean())
        R['attack'][a]=dict(windows=int(len(w)),recordings=int(has.sum()),window_recall=float((w>thr).mean()),auc=(float('nan') if fast else auc(allneg,w)),median=float(np.median(w)),segment_recall=rec)
        R['segment'][a]={}
        for k in sc_test:
            fp=float(segf[k][ns[has]-1].mean()); tp=200*rec; f1=2*tp/(2*tp+150*fp+200*(1-rec)) if tp>0 else 0.0
            R['segment'][a][k]=dict(fpr=fp,f1=float(f1))
    return R
def scores(c):
    return VAL[:,:,c].sum(2), {k:x[:,:,c].sum(2) for k,x in TEST.items()}, {a:[w[:,c].sum(1) for w in ATT[a]] for a in ATT}
OUT={'gate_names_present':sorted({V[str(ENT[i])]['name'] for i in G}),'n_gate_types':int(len(G)),'n_enter_types':int(len(ENT))}
main=run(*scores(G)); OUT['semantic_gate']=main
thr=main['threshold']
main['pre_attack_fpr']={a:float((PRE[a][:,G].sum(1)>thr).mean()) for a in ATT}; main['marker_recall']={a:float((MK[a][:,G].sum(1)>thr).mean()) for a in ATT}
OUT['all_events']=run(TOTV,TOTT,TOTA)
for cat in GATE: OUT['without_'+cat]=run(*scores(cols(ALLN-set(GATE[cat]))))
for cat in GATE: OUT['only_'+cat]=run(*scores(cols(set(GATE[cat]))))
def summ(R):
    wr=[R['attack'][a]['window_recall'] for a in SETS]; sr=[R['attack'][a]['segment_recall'] for a in SETS]
    return dict(max_fpr=max(R['fpr'].values()),mean_fpr=float(np.mean(list(R['fpr'].values()))),macro_window_recall=float(np.mean(wr)),macro_segment_recall=float(np.mean(sr)),sets_segment_recall_ge_0p9=int(sum(x>=0.9 for x in sr)),
                mean_segment_f1=float(np.mean([R['segment'][a][k]['f1'] for a in SETS for k in R['fpr']])))
S={k:summ(OUT[k]) for k in OUT if isinstance(OUT[k],dict) and 'fpr' in OUT[k]}
# random lists of the same number of event types, drawn from enter events seen in Base validation
seen=np.where(VAL.reshape(-1,len(ENT)).sum(0)>0)[0]; pool=np.union1d(seen,G); RS=[]
for r in range(1000):
    c=np.sort(rng.choice(pool,len(G),replace=False)); RS.append(summ(run(*scores(c),fast=True)))
m=S['semantic_gate']; q=lambda key: [x[key] for x in RS]
OUT['random_lists']=dict(n=1000,pool_types=int(len(pool)),
    max_fpr_quartiles=[float(np.quantile(q('max_fpr'),p)) for p in (.05,.25,.5,.75,.95)],
    mean_f1_quartiles=[float(np.quantile(q('mean_segment_f1'),p)) for p in (.05,.25,.5,.75,.95)],
    macro_segment_recall_quartiles=[float(np.quantile(q('macro_segment_recall'),p)) for p in (.05,.25,.5,.75,.95)],
    frac_max_fpr_le_semantic=float(np.mean([x['max_fpr']<=m['max_fpr'] for x in RS])),
    frac_mean_f1_ge_semantic=float(np.mean([x['mean_segment_f1']>=m['mean_segment_f1'] for x in RS])),
    frac_both=float(np.mean([x['max_fpr']<=m['max_fpr'] and x['mean_segment_f1']>=m['mean_segment_f1'] for x in RS])))
OUT['summary']=S
json.dump(OUT,open('results/gated_eval.json','w'),indent=1)
# ---------- print
print('gate: %d event types present of %d enter types: %s'%(len(G),len(ENT),', '.join(OUT['gate_names_present'])))
print('threshold: more than %.0f gated events per 0.5 s window'%thr)
print('\nA. false alarms per normal window : '+'  '.join('%s %.3f'%(k,v) for k,v in main['fpr'].items()))
print('   all-events count, same rule     : '+'  '.join('%s %.3f'%(k,v) for k,v in OUT['all_events']['fpr'].items()))
print('\nB/C. %-15s %5s %5s | %7s %6s | %7s | segment F1 (200:150) per condition'%('attack set','recs','wins','win rec','AUC','seg rec'))
for a in SETS:
    r=main['attack'][a]; print('     %-15s %5d %5d | %7.3f %6.3f | %7.2f | '%(a,r['recordings'],r['windows'],r['window_recall'],r['auc'],r['segment_recall'])+' '.join('%s %.2f'%(k,main['segment'][a][k]['f1']) for k in N))
print('\n   segment false-alarm rate by condition, averaged over attack sets: '+'  '.join('%s %.3f'%(k,np.mean([main['segment'][a][k]['fpr'] for a in SETS])) for k in N))
print('\nD. controls (macro over %d attack sets with an attack-only interval)'%len(SETS))
print('   %-22s %8s %8s %10s %10s %8s'%('gate','max FPR','mean FPR','win recall','seg recall','mean F1'))
for k,v in S.items(): print('   %-22s %8.3f %8.3f %10.3f %10.3f %8.3f'%(k,v['max_fpr'],v['mean_fpr'],v['macro_window_recall'],v['macro_segment_recall'],v['mean_segment_f1']))
r=OUT['random_lists']; print('   random lists (n=1000, %d types each from %d): max FPR 5/25/50/75/95%% = %s ; mean F1 = %s'%(len(G),r['pool_types'],' '.join('%.3f'%x for x in r['max_fpr_quartiles']),' '.join('%.3f'%x for x in r['mean_f1_quartiles'])))
print('   share of random lists with max FPR <= semantic: %.3f ; mean F1 >= semantic: %.3f ; both: %.3f'%(r['frac_max_fpr_le_semantic'],r['frac_mean_f1_ge_semantic'],r['frac_both']))
