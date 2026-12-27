"""Argument channel on the corrected within-recording protocol.
Score of a window = number of normalised argument strings it contains that never occurred in the
training PRE windows. Same splits as Table 3. Compared with the event-name detector of Table 3."""
import pickle, glob, os, json, numpy as np
A={os.path.basename(f)[:-4]:pickle.load(open(f,'rb')) for f in sorted(glob.glob('args/*.pkl'))}
T3=json.load(open(os.path.expandvars('$HOME/mnt/paper_2_idea/cashift_study/results/results_v2.json')))['table3']
def auc(neg,pos):
    if len(neg)==0 or len(pos)==0: return float('nan')
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
def vocab(recs):
    v=set()
    for rid,wins in recs:
        for lab,k,s in wins:
            if lab=='pre': v|=s
    return v
def sc(recs,v,lab): return np.array([len(s-v) for rid,wins in recs for l,k,s in wins if l==lab],float)
R={}
for mode in ('same_set','held_out_set'):
    R[mode]={}
    print('\n=====',mode); print('%-15s %9s | %-24s | %-24s'%('attack set','vocab','attack AUC: names / args','marker AUC: names / args'))
    for a,recs in A.items():
        if mode=='same_set': v=vocab(recs[:60]); te=recs[75:]
        else:
            v=set()
            for b_,rr in A.items():
                if b_!=a: v|=vocab(rr[:80])
            te=recs
        sn=sc(te,v,'pre'); sa=sc(te,v,'att'); sm=sc(te,v,'mk')
        r=dict(auc_attack=auc(sn,sa),auc_marker=auc(sn,sm),names_attack=T3[mode][a]['auc_attack'],names_marker=T3[mode][a]['auc_marker'],n_att=int(len(sa)),vocab=len(v),pre_novel_median=float(np.median(sn)) if len(sn) else None,att_novel_median=float(np.median(sa)) if len(sa) else None)
        R[mode][a]=r; f=lambda x: ' n/a ' if x is None or x!=x else '%.3f'%x
        print('%-15s %9d | %s / %s  (novel strings pre %s, attack %s) | %s / %s'%(a,len(v),f(r['names_attack']),f(r['auc_attack']),f(r['pre_novel_median']),f(r['att_novel_median']),f(r['names_marker']),f(r['auc_marker'])))
    va=np.array([r['auc_attack'] for r in R[mode].values()]); vn=np.array([r['names_attack'] for r in R[mode].values()]); ok=~np.isnan(va)
    best=np.maximum(va[ok],vn[ok])
    print('args : median %.3f, <0.75 in %d of %d, >0.95 in %d'%(np.median(va[ok]),(va[ok]<0.75).sum(),ok.sum(),(va[ok]>0.95).sum()))
    print('names: median %.3f, <0.75 in %d of %d, >0.95 in %d'%(np.median(vn[ok]),(vn[ok]<0.75).sum(),ok.sum(),(vn[ok]>0.95).sum()))
    print('better of the two per set (upper bound for a combination): median %.3f, <0.75 in %d, >0.95 in %d'%(np.median(best),(best<0.75).sum(),(best>0.95).sum()))
json.dump(R,open('args_channel_results.json','w'),indent=1)
