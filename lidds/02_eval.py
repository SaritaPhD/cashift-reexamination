"""Scores the frozen protocol (FROZEN_PROTOCOL.md) on the extracted LID-DS-2021 features."""
import json, glob, os, numpy as np
G=json.load(open('frozen_gate.json')); GATE=set(G['gate']); RATED=set(G['rated_names']); OUT={}
def score(recs,V,names_ok):
    """names_ok(name) -> bool : which novel names raise an alarm."""
    tp=fn=fp=tn=pre=0; trig={}
    for r in recs:
        al=sorted((t/1e9,n) for n,t in r['first_novel'].items() if names_ok(n))
        if r['sub']=='normal_and_attack' and r['exploit'] and r['exploit_times']:
            t0=min(r['exploit_times']); hit=[n for t,n in al if t>=t0]; early=[n for t,n in al if t<t0]
            if hit: tp+=1; trig[hit[0]]=trig.get(hit[0],0)+1
            else: fn+=1
            if early: pre+=1
        else:
            if al: fp+=1
            else: tn+=1
    p=tp/(tp+fp+pre) if tp+fp+pre else 0.0; rc=tp/(tp+fn) if tp+fn else 0.0
    return dict(attacks=tp+fn,detected=tp,normals=fp+tn,normal_false_alarms=fp,pre_exploit_false_alarms=pre,recall=rc,fpr=fp/max(fp+tn,1),precision=p,f1=2*p*rc/(p+rc) if p+rc else 0.0,first_alarm_names=trig)
print('%-15s %5s %5s | %-44s | %-44s'%('scenario','atk','norm','gated novelty: det / false alarms (normal, pre) / F1','novelty, no gate: det / false alarms / F1'))
for f in sorted(glob.glob('features/*.json')):
    R=json.load(open(f)); sc=os.path.basename(f)[:-5]; tr=[r for r in R.values() if r['split']=='training']; va=[r for r in R.values() if r['split']=='validation']; te=[r for r in R.values() if r['split']=='test']
    V=set().union(*[set(r['counts']) for r in tr]); allnames=set().union(*[set(r['counts']) for r in R.values()])
    g=score(te,V,lambda n:n in GATE); a=score(te,V,lambda n:True)
    val_new=sum(1 for r in va if any(n in GATE and n not in V for n in r['counts'])); val_new_any=sum(1 for r in va if any(n not in V for n in r['counts']))
    OUT[sc]=dict(training=len(tr),validation=len(va),test=len(te),names_in_training=len(V),gated_names_in_training=sorted(V&GATE),names_unrated=sorted(allnames-RATED),exploit_steps=sorted({n for r in te for n in r['exploit_names']}),
                 gated_novelty=g,novelty_no_gate=a,validation_recordings_with_gated_novel=val_new,validation_recordings_with_any_novel=val_new_any,
                 attack_recordings_without_exploit_time=sum(1 for r in te if r['sub']=='normal_and_attack' and not r['exploit_times']))
    print('%-15s %5d %5d | %3d / %3d, %3d / %.3f   first alarm: %-18s | %3d / %3d, %3d / %.3f'%(sc,g['attacks'],g['normals'],g['detected'],g['normal_false_alarms'],g['pre_exploit_false_alarms'],g['f1'],str(g['first_alarm_names'])[:18],a['detected'],a['normal_false_alarms'],a['pre_exploit_false_alarms'],a['f1']))
    print('      exploit steps: %s | gated names already in training: %s | validation recordings with a gated novel name: %d of %d | names never rated: %s'%(OUT[sc]['exploit_steps'],OUT[sc]['gated_names_in_training'],val_new,len(va),OUT[sc]['names_unrated'][:8]))
json.dump(OUT,open('results/frozen_test.json','w'),indent=1)
