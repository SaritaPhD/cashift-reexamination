"""Within-recording evaluation with recordings as units, bootstrap intervals, and a comparison of
each application-level attack set with normal recordings of its own application.

Part A  Evaluation C again with 0.2 s windows, cross-fitted over five folds of recordings (fit on
        60, threshold on 20, test on 20).
        A1: a control for the margin. AUC of single windows at fixed offsets after the start
            marker and after the stop marker. After the stop marker the exploit has finished, so
            what is detected there is the after-effect of the marker command.
        A2: attack windows from 0.5 s after the start marker to 0.1 s before the stop marker
            (and, for comparison, from 0.3 s). Window AUC, recording-level AUC (one pre-attack
            unit and one attack unit per recording, each the highest of the same number of window
            scores), share of recordings with any attack window above the threshold and share
            with any pre-attack window above it. Intervals: 2.5-97.5 percentiles over resampled
            recordings.
Part B  Background of the recordings. For each of the seven normal sets a detector is fitted on
        its own training recordings and scored on its own test windows, on the test windows of the
        other normal sets, and on the pre-attack and attack windows of every attack set. A
        pre-attack AUC near 0.5 means the attack recordings cannot be told from that normal set
        before the attack starts. Windows are 0.5 s, the resolution of the normal features;
        attack windows start 0.5 s after the start marker.

Run from cashift_study/. Writes results/recording_level.json."""
import numpy as np, glob, os, json, gc
FN,FA='features_v2_normal','features_v2_attack'
N={'Base':'wordpress-6-containerd-runc','App1':'jinja-2-containerd-runc','App2':'joomla-3-containerd-runc','Ver1':'wordpress-4-containerd-runc','Ver2':'wordpress-5-containerd-runc','Arch1':'wordpress-6-containerd-gvisor','Arch2':'wordpress-6-crio-runc'}
APPLVL={'CVE-2016-10033','CVE-2016-4029','CVE-2016-5487','CVE-2019-17671','CWE-400','CVE-2015-8562','CVE-2017-8917','CVE-2021-23132','CVE-2023-23752','CVE-2019-8341'}
INTERNAL=[234,324,354,358]; B=300; rng=np.random.default_rng(0)
def clean(c): c=c.astype(np.int64); c[...,INTERNAL]=0; return c
def auc(neg,pos):
    if len(neg)==0 or len(pos)==0: return float('nan')
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
class PCAres:
    def fit(s,X,var=0.95):
        s.keep=X.std(0)>0; X=X[:,s.keep]; s.mu=X.mean(0); s.sd=X.std(0)+0.05; Z=(X-s.mu)/s.sd
        U,S,Vt=np.linalg.svd(Z,full_matrices=False); e=S**2; s.k=int(np.searchsorted(np.cumsum(e)/e.sum(),var))+1; s.V=Vt[:s.k]; return s
    def score(s,X):
        if len(X)==0: return np.zeros(0)
        extra=(X[:,~s.keep]**2).sum(1); Z=(X[:,s.keep]-s.mu)/s.sd; R=Z-(Z@s.V.T)@s.V; return (R**2).sum(1)+extra/0.05**2
def Fq(c):
    c=c.astype(float); tot=np.maximum(c.sum(1,keepdims=True),1); return np.c_[np.log1p(c/tot*1e4),np.log(tot)]
def windows(a,W,lead=5,tail=1):
    """per recording: pre-attack windows (from 0.3 s after the capture starts to 0.3 s before the start
    marker) and attack windows (from lead/10 s after the start marker to tail/10 s before the stop
    marker), each W buckets of 0.1 s"""
    out=[]
    for i in range(len(a['dur'])):
        ks=int(np.floor(a['start'][i]*10)); end=a['stop'][i] if a['stop'][i]==a['stop'][i] else a['dur'][i]-0.5; ke=int(np.floor(end*10)); tb=a['tb'][i]
        g=lambda lo,hi: clean(np.array([tb[x:x+W].sum(0,dtype=np.int64) for x in range(lo,hi-W+1,W)]).reshape(-1,tb.shape[1]))
        out.append((g(3,ks-3),g(ks+lead,ke-tail)))
    return out
def cat(L,D): L=[x for x in L if len(x)]; return np.concatenate(L) if L else np.zeros((0,D),np.int64)
def measures(units,thr):
    """units: list of (pre scores, attack scores) per recording.
    paired: share of recordings whose attack maximum exceeds the pre-attack maximum of the same
    recording (ties count one half)."""
    sn=np.concatenate([p for p,_ in units]); sa=np.concatenate([q for _,q in units]); up=[]; ua=[]
    for p,q in units:
        k=min(len(p),len(q))
        if k: up.append(p[-k:].max()); ua.append(q[:k].max())
    has=[(p,q) for p,q in units if len(q)]
    up=np.array(up); ua=np.array(ua)
    return dict(window_auc=auc(sn,sa),recording_auc=auc(up,ua),
                paired=float(np.mean((ua>up)+0.5*(ua==up))) if len(up) else float('nan'),
                recall_any=float(np.mean([q.max()>thr for _,q in has])) if has else float('nan'),
                false_alarm_any=float(np.mean([p.max()>thr for p,_ in units if len(p)])))
def with_ci(folds):
    """folds: list of (units, thr); point value = mean over folds, interval from resampled recordings"""
    keys=['window_auc','recording_auc','paired','recall_any','false_alarm_any']
    pt={k:float(np.nanmean([measures(u,t)[k] for u,t in folds])) for k in keys}; bs={k:[] for k in keys}
    for _ in range(B):
        ms=[measures([u[j] for j in rng.integers(0,len(u),len(u))],t) for u,t in folds]
        for k in keys: bs[k].append(np.nanmean([m[k] for m in ms]))
    for k in keys:
        v=np.array(bs[k]); v=v[~np.isnan(v)]; pt[k+'_ci']=[float(np.percentile(v,2.5)),float(np.percentile(v,97.5))] if len(v) else [float('nan')]*2
    return pt

A={}
for f in sorted(glob.glob(FA+'/C*.npz')):
    d=np.load(f); o=np.argsort(d['ids']); A[os.path.basename(f)[:-4]]=dict(tb=d['tb'][o],dur=d['dur'][o],start=d['start'][o],stop=d['stop'][o])
D=next(iter(A.values()))['tb'].shape[2]; R={}

# ---------------- Part A1: single 0.2 s windows at fixed offsets after each marker
R['A_marker_control']={}; OFF=[('start+0.3',3),('start+0.5',5),('start+0.7',7),('start+1.1',11),('start+2.0',20),('stop+0.1',1),('stop+0.3',3)]
for k,a in A.items():
    recs=[]
    for i in range(len(a['dur'])):
        if a['stop'][i]!=a['stop'][i]: continue
        tb=a['tb'][i]; ks=int(np.floor(a['start'][i]*10)); ke=int(np.floor(a['stop'][i]*10)); nb=int(np.floor(a['dur'][i]*10)); one=lambda lo: clean(tb[lo:lo+2].sum(0,dtype=np.int64)[None,:])
        e={'pre':clean(np.array([tb[x:x+2].sum(0,dtype=np.int64) for x in range(3,ks-4,2)]).reshape(-1,D))}
        for lab,o in OFF:
            lo=(ks if lab[:5]=='start' else ke)+o; ok=(lo+2<=ke-1) if lab[:5]=='start' else (lo+2<=nb)
            e[lab]=one(lo) if ok else np.zeros((0,D),np.int64)
        recs.append(e)
    res={}
    for lab,_ in OFF:
        v=[]
        for f in range(5):
            te=range(f,len(recs),5); fit=[i for i in range(len(recs)) if i%5!=f]
            if not fit: continue
            m=PCAres().fit(Fq(cat([recs[i]['pre'] for i in fit],D))); sa=m.score(Fq(cat([recs[i][lab] for i in te],D)))
            if len(sa)>=5: v.append(auc(m.score(Fq(cat([recs[i]['pre'] for i in te],D))),sa))
        res[lab]=float(np.mean(v)) if v else None
    R['A_marker_control'][k]=res
mc=lambda lab,ks_: float(np.median([R['A_marker_control'][k][lab] for k in ks_ if R['A_marker_control'][k][lab] is not None]))
R['A_marker_control_summary']={lab:dict(application=mc(lab,[k for k in A if k in APPLVL]),cloud=mc(lab,[k for k in A if k not in APPLVL])) for lab,_ in OFF}
print('marker control, median AUC (application | cloud):',{l:'%.2f | %.2f'%(v['application'],v['cloud']) for l,v in R['A_marker_control_summary'].items()})

# ---------------- Part A2
def part_a(lead):
    S={k:windows(a,2,lead,1) for k,a in A.items()}; same={}; held={}
    for k,recs in S.items():
        if sum(len(q) for _,q in recs)<20: continue
        folds=[]
        for f in range(5):
            te=list(range(20*f,20*f+20)); tr=[i for i in range(len(recs)) if i not in te]; fit,val=tr[:60],tr[60:]
            m=PCAres().fit(Fq(cat([recs[i][0] for i in fit],D))); thr=np.quantile(m.score(Fq(cat([recs[i][0] for i in val],D))),0.99)
            folds.append(([(m.score(Fq(recs[i][0])),m.score(Fq(recs[i][1]))) for i in te],thr))
        same[k]=with_ci(folds); same[k]['attack_windows']=int(sum(len(q) for _,q in recs))
        oth=[j for j in S if j!=k]
        m=PCAres().fit(Fq(cat([p for j in oth for p,_ in S[j][:80]],D))); thr=np.quantile(m.score(Fq(cat([p for j in oth for p,_ in S[j][80:]],D))),0.99)
        held[k]=with_ci([([(m.score(Fq(p)),m.score(Fq(q))) for p,q in recs],thr)])
    summ=lambda r: dict(sets=len(r),median_recording_auc=float(np.median([x['recording_auc'] for x in r.values()])),median_window_auc=float(np.median([x['window_auc'] for x in r.values()])),
                        above_095=int(sum(x['recording_auc']>0.95 for x in r.values())),below_075=int(sum(x['recording_auc']<0.75 for x in r.values())),
                        ci_low_above_09=int(sum(x['recording_auc_ci'][0]>0.9 for x in r.values())),ci_high_below_075=int(sum(x['recording_auc_ci'][1]<0.75 for x in r.values())))
    return same,held,summ(same),summ(held)
R['A_same_set'],R['A_held_out'],R['A_same_set_summary'],R['A_held_out_summary']=part_a(5)
for k in R['A_same_set']:
    s=R['A_same_set'][k]; h=R['A_held_out'][k]
    print('%-15s same set: window %.3f recording %.3f [%.2f, %.2f] recall %.2f fa %.2f | held out: window %.3f recording %.3f [%.2f, %.2f]'%(k,s['window_auc'],s['recording_auc'],*s['recording_auc_ci'],s['recall_any'],s['false_alarm_any'],h['window_auc'],h['recording_auc'],*h['recording_auc_ci']),flush=True)
print('0.5 s after the start marker: same set',R['A_same_set_summary'],'\n   held out',R['A_held_out_summary'])
_,_,R['A_same_set_summary_margin_03'],R['A_held_out_summary_margin_03']=part_a(3)
print('0.3 s after the start marker: same set',R['A_same_set_summary_margin_03'],'\n   held out',R['A_held_out_summary_margin_03'])

# ---------------- Part A3: the helper's own threads removed (features from 63_raw_pass.py), application-level sets
R['A_helper_removed']={}
for k in sorted(APPLVL):
    f='features_v2_attack_nohelper/%s.npz'%k
    if not os.path.exists(f): continue
    d=np.load(f); o=np.argsort(d['ids']); keep=A[k]; A[k]=dict(tb=d['tb'][o],dur=d['dur'][o],start=d['start'][o],stop=d['stop'][o]); res={}
    for lead in (5,3):
        recs=windows(A[k],2,lead,1); folds=[]
        for fo in range(5):
            te=list(range(20*fo,20*fo+20)); tr=[i for i in range(len(recs)) if i not in te]; fit,val=tr[:60],tr[60:]
            m=PCAres().fit(Fq(cat([recs[i][0] for i in fit],D))); thr=np.quantile(m.score(Fq(cat([recs[i][0] for i in val],D))),0.99)
            folds.append(([(m.score(Fq(recs[i][0])),m.score(Fq(recs[i][1]))) for i in te],thr))
        w=with_ci(folds); res['lead_0.%d'%lead]=dict(recording_auc=w['recording_auc'],recording_auc_ci=w['recording_auc_ci'],window_auc=w['window_auc'])
    res['events_removed_median']=float(np.median(keep['tb'].astype(np.int64).sum((1,2))-A[k]['tb'].astype(np.int64).sum((1,2)))); A[k]=keep; R['A_helper_removed'][k]=res
    print('%-15s helper threads removed (median %d events): recording AUC %.3f [%.2f, %.2f] from 0.5 s (with them %.3f); from 0.3 s %.3f'%(k,res['events_removed_median'],res['lead_0.5']['recording_auc'],*res['lead_0.5']['recording_auc_ci'],R['A_same_set'][k]['recording_auc'],res['lead_0.3']['recording_auc']),flush=True)

# ---------------- Part A4: windows placed at the time the exploit's request is logged (64_exploit_traces.py)
R['A_at_request']={}
if os.path.exists('results/exploit_traces.json'):
    ET=json.load(open('results/exploit_traces.json'))
    for k in sorted(APPLVL):
        ro=ET[k]['request_offset_by_recording']
        if len(ro)<50 or np.median(list(ro.values()))<0.9: continue          # only where the request is clear of the marker and the helper
        d=np.load('%s/%s.npz'%(FA,k)); o=np.argsort(d['ids']); ids=d['ids'][o]; a=A[k]; recs=[]
        for i in range(len(ids)):
            if str(int(ids[i])) not in ro: continue
            tb=a['tb'][i]; ks=int(np.floor(a['start'][i]*10)); kr=int(np.floor((a['start'][i]+ro[str(int(ids[i]))])*10)); one=lambda lo: clean(tb[lo:lo+2].sum(0,dtype=np.int64)[None,:])
            recs.append(dict(pre=clean(np.array([tb[x:x+2].sum(0,dtype=np.int64) for x in range(3,ks-4,2)]).reshape(-1,D)),before=one(kr-4),at=one(kr-1),after=one(kr+1),later=one(kr+3)))
        res={'recordings':len(recs),'request_offset_median':float(np.median(list(ro.values())))}
        for lab in ('before','at','after','later'):
            v=[]
            for fo in range(5):
                te=range(fo,len(recs),5); fit=[i for i in range(len(recs)) if i%5!=fo]; m=PCAres().fit(Fq(cat([recs[i]['pre'] for i in fit],D)))
                v.append(auc(m.score(Fq(cat([recs[i]['pre'] for i in te],D))),m.score(Fq(cat([recs[i][lab] for i in te],D)))))
            res[lab]=float(np.mean(v))
        R['A_at_request'][k]=res; print('%-15s request logged %.1f s after the marker; window AUC 0.4 s before %.2f, at the request %.2f, 0.2 s after %.2f, 0.4 s after %.2f'%(k,res['request_offset_median'],res['before'],res['at'],res['after'],res['later']),flush=True)

# ---------------- Part B
S5={k:windows(A[k],5,5,0) for k in A}; NT={}; MODEL={}
for name in N:
    d=np.load('%s/%s.npz'%(FN,N[name])); o=np.argsort(d['ids']); tb=d['tb'][o]; n=len(tb); te0=n-n//10; ntr=int(te0*0.8)
    pick=lambda rows,per: clean(np.concatenate([tb[i,rng.choice(np.arange(1,29),per,replace=False)] for i in rows]))
    fit,val,NT[name]=pick(range(0,ntr),6),pick(range(ntr,te0),6),pick(range(te0,n),12); del tb,d; gc.collect()
    m=PCAres().fit(Fq(fit)); MODEL[name]=(m,float(np.quantile(m.score(Fq(val)),0.99)))
R['B_normal_vs_normal']={a:{b:auc(MODEL[a][0].score(Fq(NT[a])),MODEL[a][0].score(Fq(NT[b]))) for b in N if b!=a} for a in N}
R['B_attack_sets']={}
for k in A:
    res={}
    for name in N:
        m,thr=MODEL[name]; sn=m.score(Fq(NT[name])); units=[(m.score(Fq(p)),m.score(Fq(q))) for p,q in S5[k]]
        def stat(u):
            sp=np.concatenate([p for p,_ in u]); sa=np.concatenate([q for _,q in u])
            return [auc(sn,sp),auc(sn,sa),float((sp>thr).mean()) if len(sp) else float('nan')]
        pt=stat(units); e=dict(preattack_auc=pt[0],attack_auc=pt[1],preattack_windows_flagged=pt[2])
        if name in ('App1','App2'):
            bs=np.array([stat([units[j] for j in rng.integers(0,len(units),len(units))]) for _ in range(200)])
            e['preattack_auc_ci']=[float(np.nanpercentile(bs[:,0],2.5)),float(np.nanpercentile(bs[:,0],97.5))]
            if pt[1]==pt[1]: e['attack_auc_ci']=[float(np.nanpercentile(bs[:,1],2.5)),float(np.nanpercentile(bs[:,1],97.5))]
        res[name]=e
    R['B_attack_sets'][k]=res
    print('%-15s pre-attack AUC '%k+' '.join('%s %.2f'%(n_,res[n_]['preattack_auc']) for n_ in N)+' | attack AUC App1 %.2f App2 %.2f'%(res['App1']['attack_auc'],res['App2']['attack_auc']),flush=True)
print('normal vs normal:'); [print('  model %-5s '%a+' '.join('%s %.2f'%(b,v) for b,v in r.items())) for a,r in R['B_normal_vs_normal'].items()]
wp=['Base','Ver1','Ver2','Arch1','Arch2']; pre=lambda k,g: [R['B_attack_sets'][k][n_]['preattack_auc'] for n_ in g]
like=[k for k in A if max(pre(k,['App1','App2']))<0.65]
R['B_summary']=dict(attack_sets=len(A),min_preattack_auc_vs_wordpress_normals=float(min(min(pre(k,wp)) for k in A)),
                    sets_like_app_normals=like,n_like=len(like),
                    attack_auc_app2_of_those={k:R['B_attack_sets'][k]['App2']['attack_auc'] for k in like},
                    n_like_attack_above_095=int(sum(R['B_attack_sets'][k]['App2']['attack_auc']>0.95 for k in like if R['B_attack_sets'][k]['App2']['attack_auc']==R['B_attack_sets'][k]['App2']['attack_auc'])),
                    n_like_with_attack_windows=int(sum(R['B_attack_sets'][k]['App2']['attack_auc']==R['B_attack_sets'][k]['App2']['attack_auc'] for k in like)))
print('B',R['B_summary'])
# ---------------- robustness: the same with event types merged by system-call name (enter/exit and the
# two ways Sysdig can store a call, as a dedicated event or as a generic one, counted together)
voc=json.load(open('event_vocabulary.json')); names=sorted({v['name'] for v in voc.values()}); nid={n:i for i,n in enumerate(names)}
col=np.full(D,len(names)); 
for c,v in voc.items():
    if int(c)<D: col[int(c)]=nid[v['name']]
def merge(c):
    out=np.zeros((len(c),len(names)+1),np.int64)
    for j in np.nonzero(c.sum(0))[0]: out[:,col[j]]+=c[:,j]
    return out
rate=lambda c: c.sum(0)/max(c.sum(),1)*1e4
kinds={}
for c,v in voc.items():
    if v['name']=='newfstatat' and int(c)<D: kinds.setdefault(v['kind'],[]).append(int(c))
R['B_newfstatat_per_10k']={n_:{kd:float(rate(NT[n_])[cs].sum()) for kd,cs in kinds.items()} for n_ in N}
R['B_newfstatat_per_10k']['pre-attack windows, all attack sets']={kd:float(rate(cat([p for k in A for p,_ in S5[k]],D))[cs].sum()) for kd,cs in kinds.items()}
MT={n_:merge(NT[n_]) for n_ in N}; MM={}
for name in N:
    d=np.load('%s/%s.npz'%(FN,N[name])); o=np.argsort(d['ids']); tb=d['tb'][o]; ntr=int((len(tb)-len(tb)//10)*0.8)
    MM[name]=PCAres().fit(Fq(merge(clean(np.concatenate([tb[i,rng.choice(np.arange(1,29),6,replace=False)] for i in range(ntr)]))))); del tb,d; gc.collect()
R['B_merged_by_name']={k:{n_:dict(preattack_auc=auc(MM[n_].score(Fq(MT[n_])),MM[n_].score(Fq(merge(cat([p for p,_ in S5[k]],D))))),
                                  attack_auc=auc(MM[n_].score(Fq(MT[n_])),MM[n_].score(Fq(merge(cat([q for _,q in S5[k]],D)))))) for n_ in N} for k in A}
R['B_merged_normal_vs_normal']={a:{b:auc(MM[a].score(Fq(MT[a])),MM[a].score(Fq(MT[b]))) for b in N if b!=a} for a in N}
rb=rate(MT['Base']); ra=rate(MT['App2']); rp=rate(merge(cat([p for k in like for p,_ in S5[k]],D))); top=np.argsort(-np.abs(np.log1p(rb)-np.log1p(ra)))[:10]
R['B_call_rates_per_10k']=[dict(call=names[i] if i<len(names) else 'other',base_normal=float(rb[i]),app2_normal=float(ra[i]),preattack=float(rp[i])) for i in top]
med=lambda n_,key,src: float(np.nanmedian([src[k][n_][key] for k in A]))
print('pre-attack AUC, median over attack sets:  '+'  '.join('%s %.2f (merged %.2f)'%(n_,med(n_,'preattack_auc',R['B_attack_sets']),med(n_,'preattack_auc',R['B_merged_by_name'])) for n_ in N))
print('newfstatat per 10k events:',R['B_newfstatat_per_10k'])
for e in R['B_call_rates_per_10k']: print('  %-14s Base %7.1f  App2 %7.1f  pre-attack %7.1f'%(e['call'],e['base_normal'],e['app2_normal'],e['preattack']))
json.dump(R,open('results/recording_level.json','w'),indent=1)
