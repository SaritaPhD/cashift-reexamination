"""Scores the STIDE runs (05_stide.py) like the frozen test of the yardstick rule: an attack recording
is detected if the first alarm comes at or after the exploit time; a first alarm before the exploit
time, or any alarm in a normal test recording, is a false alarm. Writes results/stide.json."""
import json, glob, os
OUT={}; T=dict(att=0,det=0,norm=0,fa=0,pre=0)
print('%-22s %9s %9s %9s %14s %14s'%('scenario','n-grams','threshold','detected','normal alarms','before exploit'))
for f in sorted(glob.glob('stide/*.json')):
    S=json.load(open(f)); sc=os.path.basename(f)[:-5]; att=det=norm=fa=pre=0
    for r in S['test'].values():
        if r['sub']=='normal_and_attack' and r['exploit'] and r['exploit_times']:
            att+=1; t0=min(r['exploit_times']); a=r['first_alarm']
            if a is not None and a/1e9>=t0: det+=1
            elif a is not None: pre+=1
        else:
            norm+=1; fa+=r['first_alarm'] is not None
    OUT[sc]=dict(ngram=S['n'],window=S['window'],training_ngrams=S['training_ngrams'],threshold=S['threshold'],attacks=att,detected=det,normals=norm,normal_false_alarms=fa,pre_exploit_false_alarms=pre,recall=det/max(att,1),fpr=fa/max(norm,1))
    for k,v in zip(('att','det','norm','fa','pre'),(att,det,norm,fa,pre)): T[k]+=v
    print('%-22s %9d %9d %5d/%-4d %8d/%-5d %8d'%(sc,S['training_ngrams'],S['threshold'],det,att,fa,norm,pre))
OUT['_total']=dict(scenarios=len(OUT),attacks=T['att'],detected=T['det'],normals=T['norm'],normal_false_alarms=T['fa'],pre_exploit_false_alarms=T['pre'],recall=T['det']/max(T['att'],1),fpr=T['fa']/max(T['norm'],1),
                   scenarios_recall_ge_0p9=sum(v['recall']>=0.9 for k,v in OUT.items()))
print('total: detected %d of %d (%.1f%%), normal recordings with an alarm %d of %d (%.2f%%), first alarm before the exploit %d; scenarios with recall >= 0.9: %d'%(T['det'],T['att'],100*OUT['_total']['recall'],T['fa'],T['norm'],100*OUT['_total']['fpr'],T['pre'],OUT['_total']['scenarios_recall_ge_0p9']))
# the two novelty rules under the same first-alarm rule (their frozen test counts any alarm at or after the exploit time)
G=set(json.load(open('frozen_gate.json'))['gate']); FA={}
for f in sorted(glob.glob('features/*.json')):
    R=json.load(open(f)); sc=os.path.basename(f)[:-5]; res={}
    for nm,ok in (('gated_novelty',lambda n:n in G),('novelty_no_gate',lambda n:True)):
        det=0
        for r in R.values():
            if r['split']=='test' and r['sub']=='normal_and_attack' and r['exploit'] and r['exploit_times']:
                al=[t/1e9 for n,t in r['first_novel'].items() if ok(n)]; det+=bool(al) and min(al)>=min(r['exploit_times'])
        res[nm]=det
    FA[sc]=res
OUT['_first_alarm_rule']=dict(per_scenario=FA,gated_novelty=sum(v['gated_novelty'] for v in FA.values()),novelty_no_gate=sum(v['novelty_no_gate'] for v in FA.values()))
print('first-alarm rule: gated novelty %d, novelty without gate %d'%(OUT['_first_alarm_rule']['gated_novelty'],OUT['_first_alarm_rule']['novelty_no_gate']))
json.dump(OUT,open('results/stide.json','w'),indent=1)
