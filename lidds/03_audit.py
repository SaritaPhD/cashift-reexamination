"""The CAShift audit questions asked of LID-DS-2021 (4 scenarios): can recording length or event
count, without reading any system call, tell attack recordings from normal test recordings?"""
import json, glob, os, numpy as np
def auc(neg,pos):
    s=np.r_[neg,pos]; u,inv=np.unique(s,return_inverse=True); r=s.argsort().argsort()+1.0
    rs=np.zeros(len(u)); cn=np.zeros(len(u)); np.add.at(rs,inv,r); np.add.at(cn,inv,1); r=(rs/cn)[inv]
    return float((r[len(neg):].sum()-len(pos)*(len(pos)+1)/2)/(len(neg)*len(pos)))
def best_bal(neg,pos):
    b=0.5
    for t in np.unique(np.r_[neg,pos]):
        for sgn in (1,-1): b=max(b,0.5*((sgn*pos>sgn*t).mean()+(sgn*neg<=sgn*t).mean()))
    return float(b)
OUT={}
print('%-15s | duration s: normal median, attack median, AUC, best balanced accuracy | events: normal median, attack median, AUC, best balanced accuracy'%'scenario')
for f in sorted(glob.glob('features/*.json')):
    R=json.load(open(f)); sc=os.path.basename(f)[:-5]; te=[r for r in R.values() if r['split']=='test' and r['t_last'] and r['t_first']]
    n=[r for r in te if r['sub']=='normal']; a=[r for r in te if r['sub']=='normal_and_attack']
    d=lambda L: np.array([(r['t_last']-r['t_first'])/1e9 for r in L]); e=lambda L: np.array([r['lines'] for r in L],float)
    o=dict(duration=dict(normal_median=float(np.median(d(n))),attack_median=float(np.median(d(a))),auc=auc(d(n),d(a)),best_balanced_accuracy=best_bal(d(n),d(a))),
           events=dict(normal_median=float(np.median(e(n))),attack_median=float(np.median(e(a))),auc=auc(e(n),e(a)),best_balanced_accuracy=best_bal(e(n),e(a))),normal=len(n),attack=len(a))
    OUT[sc]=o; print('%-15s | %6.1f %6.1f  AUC %.3f  bal.acc %.3f | %9.0f %9.0f  AUC %.3f  bal.acc %.3f'%(sc,o['duration']['normal_median'],o['duration']['attack_median'],o['duration']['auc'],o['duration']['best_balanced_accuracy'],o['events']['normal_median'],o['events']['attack_median'],o['events']['auc'],o['events']['best_balanced_accuracy']))
json.dump(OUT,open('results/audit_length.json','w'),indent=1)
