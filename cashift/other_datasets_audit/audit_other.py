"""Shortcut audit of three public system-call datasets (encoded copies in DongTing's npz.zip).
Question: can attack and normal sequences be told apart without reading which calls they contain?
Rules use only (a) sequence length, (b) number of distinct call numbers. Thresholds/directions are
fitted on training parts and scored on held-out parts.
NOTE: np.load(allow_pickle=True) executes pickled data - only run on the official Zenodo file."""
import numpy as np, json, sys
P=sys.argv[1] if len(sys.argv)>1 else 'npz'
def auc(neg,pos):
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
def stats(x): return dict(n=int(len(x)),min=int(x.min()),q25=int(np.percentile(x,25)),median=int(np.median(x)),q75=int(np.percentile(x,75)),max=int(x.max()))
def best_rule(xn,xa):
    """single threshold + direction maximising balanced accuracy on the given (training) data"""
    best=(0,None,None)
    for t in np.unique(np.r_[xn,xa]):
        for d in (1,-1):
            ba=((d*xa>d*t).mean()+(d*xn<=d*t).mean())/2
            if ba>best[0]: best=(ba,float(t),d)
    return best
L=lambda part: (np.array([len(s) for s in part]),np.array([len(set(np.asarray(s).tolist())) for s in part]))
R={}
adfa=np.load(P+'/Adfa.npz',allow_pickle=True)['arr_0']; plaid=np.load(P+'/Plaid.npz',allow_pickle=True)['arr_0']
dn=np.load(P+'/DT-Normal.npz',allow_pickle=True)['arr_0']; da=np.load(P+'/DT-Abnormal.npz',allow_pickle=True)['arr_0']
sets={'ADFA-LD':dict(n_fit=L(adfa[0]),n_test=L(adfa[2]),a=L(adfa[3]),note='parts 0/1/2 = normal (3567/892/746), part 3 = attack (746); attack has no training part, so the rule is fitted on normal train + first half of attacks and scored on normal test + second half'),
      'PLAID':dict(n_fit=L(plaid[0]),n_test=L(plaid[2]),a=L(plaid[3]),note='parts 0/1/2 = normal, part 3 = attack (1145); same fitting scheme as ADFA-LD'),
      'DongTing':dict(n_fit=L(dn[0]),n_test=L(dn[1]),a_fit=L(da[0]),a=L(da[1]),note='DT-Normal parts 0/1 vs DT-Abnormal parts 0/1 (class given by file name); rule fitted on part 0, scored on part 1')}
print('%-9s %-22s %-28s %-28s %8s %22s'%('dataset','feature','normal (test) med [q25-q75]','attack (test) med [q25-q75]','AUC','held-out bal. accuracy'))
for name,s in sets.items():
    R[name]={'note':s['note']}
    for j,feat in enumerate(['sequence length','distinct call numbers']):
        xn_fit,xn=s['n_fit'][j],s['n_test'][j]
        if 'a_fit' in s: xa_fit,xa=s['a_fit'][j],s['a'][j]
        else:
            h=len(s['a'][j])//2; xa_fit,xa=s['a'][j][:h],s['a'][j][h:]
        ba_fit,t,d=best_rule(xn_fit,xa_fit); ba=((d*xa>d*t).mean()+(d*xn<=d*t).mean())/2; a=auc(xn,xa); a=max(a,1-a)
        R[name][feat]=dict(normal=stats(xn),attack=stats(xa),auc=a,rule='flag if %s %s %g'%(feat,'>' if d==1 else '<',t),balanced_accuracy=float(ba))
        sn,sa=stats(xn),stats(xa)
        print('%-9s %-22s %-28s %-28s %8.3f %10.3f  (%s)'%(name,feat,'%d [%d-%d]'%(sn['median'],sn['q25'],sn['q75']),'%d [%d-%d]'%(sa['median'],sa['q25'],sa['q75']),a,ba,R[name][feat]['rule']))
json.dump(R,open('audit_other_datasets.json','w'),indent=1)
