"""Writes RESULTS_frozen_test.md and RESULTS_audit.md from results/*.json and features/*.json."""
import json, glob, os, numpy as np
R=json.load(open('results/frozen_test.json')); A=json.load(open('results/audit_length.json'))
EXP={'DETECTED':['CVE-2020-23839','PHP_CWE-434','CVE-2017-12635_6','CVE-2020-9484','CVE-2020-13942','EPS_CWE-434'],
     'MISSED':['CVE-2014-0160','CVE-2018-3760','Bruteforce_CWE-307','CVE-2012-2122','CVE-2017-7529','CVE-2019-5418','CWE-89-SQL-injection','Juice-Shop','ZipSlip']}
exp={s:k for k,v in EXP.items() for s in v}
L=['# LID-DS-2021, all 15 scenarios: result of the frozen test (25 Nov 2026)\n','Protocol and expectations: FROZEN_PROTOCOL.md (first four scenarios 23 Nov, addendum for the other eleven 24 Nov, both written before extraction). Gate: frozen_gate.json. Numbers written by this script from results/frozen_test.json.\n',
'| Scenario | Expected | Attack recordings detected | False alarms: normal recordings / before the exploit | F1 | As expected? | No gate: detected | No gate: false alarms | No gate F1 |','|---|---|---|---|---|---|---|---|---|']
tn=fa=pre=det=att=ok=0; nfa=0; ndet=0; gdet=0
for sc in sorted(R):
    g=R[sc]['gated_novelty']; a=R[sc]['novelty_no_gate']; tn+=g['normals']; fa+=g['normal_false_alarms']; pre+=g['pre_exploit_false_alarms']; nfa+=a['normal_false_alarms']+a['pre_exploit_false_alarms']
    got='DETECTED' if g['recall']>=0.9 else ('MISSED' if g['recall']<=0.1 else 'PARTLY'); good=(got==exp[sc]); ok+=good; gdet+=got=='DETECTED'; ndet+=a['recall']>=0.9
    if got=='DETECTED': det+=g['detected']; att+=g['attacks']
    L.append('| %s | %s | %d of %d | %d of %d / %d | %.3f | %s | %d of %d | %d | %.3f |'%(sc,exp[sc].lower(),g['detected'],g['attacks'],g['normal_false_alarms'],g['normals'],g['pre_exploit_false_alarms'],g['f1'],'yes' if good else 'NO',a['detected'],a['attacks'],a['normal_false_alarms']+a['pre_exploit_false_alarms'],a['f1']))
eps=R['EPS_CWE-434']['gated_names_in_training']
L+=['\nSummary. Gated novelty: %d false alarms in %d normal test recordings and %d alarms before an exploit, over all 15 scenarios. %d scenarios detected (%d of %d attack recordings in them), %d missed. %d of 15 expectations held.\n'%(fa,tn,pre,gdet,det,att,15-gdet,ok),
'The one expectation that failed is EPS_CWE-434: its normal workload already starts programs (gated names in training: %s), so execve raises no alarm. This is the failure mode named in the protocol before extraction.\n'%', '.join(eps),
'Novelty without the gate detects %d of 15 scenarios with %d false alarms in total. On this dataset, which has no environment shift, it covers more attacks than the gate; the gate keeps only the program-starting attacks and has no false alarms. Under environment shift the ungated rule flags 86-100%% of normal windows (CAShift, Table 7a).\n'%(ndet,nfa),
'Not yet done: comparison with the baselines published for LID-DS-2021.']
open('RESULTS_frozen_test.md','w').write('\n'.join(L)+'\n'); print(L[-4]); print(L[-2])
L=['# LID-DS-2021, all 15 scenarios: the recording-length audit (25 Nov 2026)\n','Length = time from the first to the last recorded system call of a recording. Rule: one threshold on length (or on the number of recorded events). Numbers from results/audit_length.json and features/*.json.\n',
'| Scenario | Normal test recordings: shortest (s) | Attack recordings: longest (s) | Attack recordings: median (s) | Length rule: best balanced accuracy | Event-count rule: best balanced accuracy |','|---|---|---|---|---|---|']
n1=n2=0
for f in sorted(glob.glob('features/*.json')):
    F=json.load(open(f)); sc=os.path.basename(f)[:-5]; te=[r for r in F.values() if r['split']=='test' and r['t_first']]
    d=lambda sub: np.array([(r['t_last']-r['t_first'])/1e9 for r in te if r['sub']==sub]); b1=A[sc]['duration']['best_balanced_accuracy']; b2=A[sc]['events']['best_balanced_accuracy']; n1+=b1>=0.995; n2+=max(b1,b2)>=0.995
    L.append('| %s | %.1f | %.1f | %.1f | %.3f | %.3f |'%(sc,d('normal').min(),d('normal_and_attack').max(),np.median(d('normal_and_attack')),b1,b2))
L+=['\nA length threshold alone separates attack from normal test recordings with balanced accuracy of at least 0.995 in %d of 15 scenarios; length or event count does so in %d of 15. The lowest value of the better rule over all scenarios is %.3f.\n'%(n1,n2,min(max(A[s]['duration']['best_balanced_accuracy'],A[s]['events']['best_balanced_accuracy']) for s in A)),
'The threshold here is the best one on the test recordings, so these figures are an upper bound for a rule fitted on other data; where the two classes do not overlap at all (shortest normal longer than longest attack) the bound is exact.\n',
'Scope: this affects any evaluation that classifies whole recordings. It does not affect the timestamp-based scoring of the LID-DS reports (alarm at or after the exploit time), which is the scoring used in RESULTS_frozen_test.md.']
open('RESULTS_audit.md','w').write('\n'.join(L)+'\n'); print(L[-5])
