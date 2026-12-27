"""Pilot: semantic gating on system calls. Only events that change process, privilege, namespace or
kernel state are counted (the system-call analogue of gating log lines by severity).
Score of a 0.5 s window = number of such events. No model is trained. The threshold is the 99th
percentile of Base validation windows and is applied unchanged to all seven conditions.
Negatives: windows from 2.0 s onward of normal test recordings. Positives: windows between the
authors' markers (0.3 s margins) of attack recordings. PRE windows of attack recordings are
reported too, as a check that the attack environment itself does not trigger the score."""
import numpy as np, glob, os, json, gc
V=json.load(open('event_vocabulary.json'))
G={'process':['execve','execveat','clone','clone3','fork','vfork'],
   'privilege':['setuid','setgid','setresuid','setresgid','setreuid','setregid','setgroups','capset','keyctl','seccomp'],
   'namespace':['setns','unshare','mount','umount','umount2','chroot','pivot_root'],
   'kernel':['ptrace','init_module','finit_module','bpf','perf_event_open','userfaultfd']}
names={n for L in G.values() for n in L}
TOK=np.array(sorted(int(k) for k,e in V.items() if e['name'] in names and e['dir']=='>'))     # enter events only
print('gated event names present in the data:',sorted({V[str(t)]['name'] for t in TOK}))
N={'Base':'wordpress-6-containerd-runc','App1':'jinja-2-containerd-runc','App2':'joomla-3-containerd-runc','Ver1':'wordpress-4-containerd-runc','Ver2':'wordpress-5-containerd-runc','Arch1':'wordpress-6-containerd-gvisor','Arch2':'wordpress-6-crio-runc'}
def auc(neg,pos):
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
NORM={}
for k,v in N.items():
    d=np.load('features_v2_normal/%s.npz'%v); o=np.argsort(d['ids'])[5:]; g=d['tb'][o][:,4:29][:,:,TOK].sum(2).astype(float); n=len(g)
    NORM[k]=dict(val=g[int((n-n//10)*0.8):n-n//10].ravel(),test=g[n-n//10:].ravel()); del d; gc.collect()
thr=np.quantile(NORM['Base']['val'],0.99)
print('\nthreshold: more than %.0f gated events in a 0.5 s window (99th percentile of Base validation windows; median %.0f)'%(thr,np.median(NORM['Base']['val'])))
print('false-alarm rate per normal window: '+'  '.join('%s %.3f'%(k,(d['test']>thr).mean()) for k,d in NORM.items()))
print('gated events per normal 0.5 s window, median / 99th pct: '+'  '.join('%s %.0f/%.0f'%(k,np.median(d['test']),np.quantile(d['test'],0.99)) for k,d in NORM.items()))
allneg=np.concatenate([d['test'] for d in NORM.values()]); R={'threshold':float(thr),'fpr':{k:float((d['test']>thr).mean()) for k,d in NORM.items()},'attack':{}}
print('\n%-15s %6s %7s %7s | %8s %8s | %10s %10s'%('attack set','wins','recall','AUC','PRE fpr','mkr rec','med count','rec-level'))
for f in sorted(glob.glob('features_v2_attack/C*.npz')):
    d=np.load(f); o=np.argsort(d['ids']); at=[];pre=[];mk=[];rl=[]
    for i in o:
        t=d['tb'][i][:,TOK].sum(1).astype(float); st=d['start'][i]; sp=d['stop'][i]; end=sp if sp==sp else d['dur'][i]-0.5; ks=int(np.floor(st*10)); ke=int(np.floor(end*10))
        w=[t[x:x+5].sum() for x in range(ks+3,ke-3-5+1,5)]; at+=w; rl.append(max(w)>thr if w else np.nan)
        pre+=[t[x:x+5].sum() for x in range(3,ks-3-5+1,5)]; mk.append(t[ks-2:ks+3].sum())
    a=os.path.basename(f)[:-4]; at=np.array(at); pre=np.array(pre); mk=np.array(mk); rl=np.array(rl,float)
    row=dict(n=int(len(at)),pre_fpr=float((pre>thr).mean()),marker_recall=float((mk>thr).mean()))
    if len(at): row.update(recall=float((at>thr).mean()),auc=auc(allneg,at),median=float(np.median(at)),recording_recall=float(np.nanmean(rl)))
    R['attack'][a]=row
    print('%-15s %6d %7s %7s | %8.3f %8.3f | %10s %10s'%(a,len(at),'%.3f'%row['recall'] if len(at) else 'n/a','%.3f'%row['auc'] if len(at) else 'n/a',row['pre_fpr'],row['marker_recall'],'%.0f'%row['median'] if len(at) else 'n/a','%.2f'%row['recording_recall'] if len(at) else 'n/a'))
v=[x['auc'] for x in R['attack'].values() if 'auc' in x]; rr=[x['recording_recall'] for x in R['attack'].values() if 'recording_recall' in x]
print('attack AUC vs normal windows of all seven conditions: median %.3f, <0.75 in %d of %d, >0.95 in %d | recordings with at least one flagged attack window: median %.2f, >=0.9 in %d sets'%(np.median(v),sum(x<0.75 for x in v),len(v),sum(x>0.95 for x in v),np.median(rr),sum(x>=0.9 for x in rr)))
json.dump(R,open('results/gated_pilot.json','w'),indent=1)
