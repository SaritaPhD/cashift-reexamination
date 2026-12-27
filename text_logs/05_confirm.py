"""Confirmation test on Spirit (and the Liberty false-alarm check), exactly as frozen in
FROZEN_PROTOCOL_logs.md: wording 3, severe = at least 2 of 3 models with P(Yes) > 0.5,
detector = gated novelty. Each model alone and the other wordings are robustness rows only."""
import json, glob, os, re, numpy as np
W=100; M=['Qwen2.5-7B-Instruct','Phi-3.5-mini-instruct','Qwen2.5-3B-Instruct']
LEX=re.compile(r'error|fail|fatal|panic|critical|exception|abort|fault|corrupt|denied|refused|timeout|timed out|unable|cannot|invalid|kill',re.I)
def met(y,yh):
    tp=int((yh&(y==1)).sum()); fp=int((yh&(y==0)).sum()); fn=int((~yh&(y==1)).sum()); tn=int((~yh&(y==0)).sum())
    p=tp/(tp+fp) if tp+fp else 0.0; r=tp/(tp+fn) if tp+fn else 0.0; return dict(P=p,R=r,F1=2*p*r/(p+r) if p+r else 0.0,FPR=fp/max(fp+tn,1),flagged_benign=fp,benign=fp+tn)
OUT={}
for ds in ['spirit','liberty']:
    tid=np.load('parsed/%s_tid.npy'%ds); al=np.load('parsed/%s_alert.npy'%ds); n=len(tid)//W; tid=tid[:n*W].reshape(n,W); y=al[:n*W].reshape(n,W).any(1).astype(int); T=int(tid.max())+1
    TPL=json.load(open('parsed/%s_templates.json'%ds))['templates']
    S={}
    for m in M:
        d=json.load(open('ratings/step4/ratings_%s.json'%m))['tasks'][ds]; s=np.zeros((3,T)); s[:,np.array(d['ids'])]=np.array(d['scores']); S[m]=s
    v3=sum((S[m][2]>0.5).astype(int) for m in M)
    gates={'FROZEN: wording 3, 2 of 3 models':v3>=2,'no gate (unseen-template rule)':np.ones(T,bool),'keyword list':np.array([bool(LEX.search(TPL[str(k)])) for k in range(T)])}
    for m in M: gates['wording 3, %s alone'%m]=S[m][2]>0.5
    for w in (0,1): gates['wording %d, 2 of 3 models'%(w+1)]=sum((S[m][w]>0.5).astype(int) for m in M)>=2
    res={}
    for name,sev in gates.items():
        g=sev[tid]; r={'severe_templates':int(sev.sum())}
        for split,a,b in [('standard 80/20',.8,.8),('paper-1 60/10/30',.6,.7)]:
            tr=np.arange(int(n*a)); ben=tr[y[tr]==0]; te=np.arange(int(n*b),n); v=np.zeros(T,bool); v[np.unique(tid[ben][g[ben]])]=True
            r[split]=met(y[te],(g[te]&~v[tid[te]]).sum(1)>=1); r[split]['test_windows']=int(len(te)); r[split]['test_anomalous']=int(y[te].sum())
        res[name]=r
    OUT[ds]=res
    print('\n%s: %d windows, %d templates | test anomalous windows: 80/20 %d, paper-1 %d'%(ds,n,T,res['keyword list']['standard 80/20']['test_anomalous'],res['keyword list']['paper-1 60/10/30']['test_anomalous']))
    print('   %-36s %6s | 80/20: F1 (P / R) false alarms          | paper-1: F1 (P / R) false alarms'%('gate','severe'))
    for name,r in res.items():
        a=r['standard 80/20']; b=r['paper-1 60/10/30']
        print('   %-36s %6d | %.3f (%.3f / %.3f) %5d of %6d | %.3f (%.3f / %.3f) %5d of %6d'%(name,r['severe_templates'],a['F1'],a['P'],a['R'],a['flagged_benign'],a['benign'],b['F1'],b['P'],b['R'],b['flagged_benign'],b['benign']))
json.dump(OUT,open('results_confirmation_spirit_liberty.json','w'),indent=1)
