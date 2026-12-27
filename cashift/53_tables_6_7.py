"""Appends Tables 6 and 7 to TABLES.md from the result JSON files (no number is typed by hand)."""
import json, zipfile, re
R2=json.load(open('results/results_v2.json')); GV=json.load(open('results/gated_vs_learned.json')); GE=json.load(open('results/gated_eval.json')); HB=json.load(open('results/harness_burst_check.json'))
z=zipfile.ZipFile('../CAShift-master.zip'); base='CAShift-master/Dataset/attack/application/'
ALIAS={'CVE-2017-5487':'CVE-2016-5487'}        # folder name in the code repository -> name of the data set
rows=[]
for d in sorted({n[len(base):].split('/')[0] for n in z.namelist() if n.startswith(base) and n[len(base):]}):
    try: ex=z.read(base+d+'/exploit.py').decode('utf8','ignore')
    except KeyError: ex=''
    helper=bool(re.search(r"subprocess\.run\(\['minikube', *'service'",ex)); rows.append((ALIAS.get(d,d),helper))
def find(o,key):
    if isinstance(o,dict):
        if key in o and isinstance(o[key],dict) and 'auc_marker' in o[key]: return o[key]
        for v in o.values():
            r=find(v,key)
            if r: return r
    return None
def heldout(o,key,path=()):
    out=[]
    if isinstance(o,dict):
        for k,v in o.items():
            if k==key and isinstance(v,(dict,float)): out.append((path,v))
            out+=heldout(v,key,path+(k,))
    return out
L=['\n## Table 6. Application-level attacks: what separates the "easy" sets from the rest (20 Nov 2026)\n',
   'In five of the ten application-level sets the exploit script itself runs `minikube service <app> --url` after the "Attack Start" marker (to look up the web address). That helper opens an SSH session into the recorded node and runs `sudo pgrep kube-apiserver`, which adds about 100 privilege and namespace events 0.2-0.5 s after the marker. In the other five sets the address is looked up once, before recording starts. Source: `exploit.py` in the authors\' repository; program starts read from the recordings by `52_harness_burst_check.py`.\n',
   '| Attack set | Helper call inside the recorded attack interval | sshd / pgrep program starts seen in the burst (4 recordings) | Recordings flagged by gate-count | Window recall, gated novelty | AUC attack vs pre-attack windows, PCA with reset |','|---|---|---|---|---|---|']
for a,h in rows:
    g=GE['semantic_gate']['attack'].get(a); v=GV['attack'].get(a,{})
    b=HB.get(a,{}).get('burst (+0.15..+0.6 s)'); seen='not checked' if b is None else ('yes' if any('sshd' in s or 'pgrep' in s for s,_ in b) else 'no')
    L.append('| %s | %s | %s | %s | %s | %s |'%(a,'yes' if h else 'no',seen,'%.2f'%g['segment_recall'] if g else 'n/a','%.2f'%v['gated-novelty']['recall'] if 'gated-novelty' in v else 'n/a','%.2f'%v['PCA + reset']['auc'] if 'PCA + reset' in v else 'n/a (1 window)'))
L+=['\nReading: every application-level set that looks detectable contains the helper call, and every set without it is near chance. For these ten sets the benchmark measures the collection script, not the attack.\n',
    '## Table 7. Semantic gating against a learned detector, everything fitted on Base normals only (20 Nov 2026)\n',
    'Windows of 0.5 s, enter events only. gate-count: number of events on a fixed list of %d process / privilege / namespace / kernel-control calls, threshold = 99th percentile over Base validation windows (more than %.0f). gated-novelty: at least one gated event of a type never seen in Base training. novelty: same without the gate. PCA: residual on event-name frequencies, Base threshold; "reset" re-estimates the threshold from 50 unlabeled recordings of the test condition. Scripts `50_gated_eval.py`, `51_gated_vs_learned.py`.\n'%(len(GE['gate_names_present']),GE['semantic_gate']['threshold']),
    '**7a. Normal test windows flagged (false alarms)**\n','| Test | gate-count | gated-novelty | novelty (no gate) | PCA | PCA + reset |','|---|---|---|---|---|---|']
for k,r in GV['normal_fpr'].items(): L.append('| %s | %.3f | %.3f | %.3f | %.3f | %.3f |'%(k,r['gate-count'],r['gated-novelty'],r['novelty'],r['PCA'],r['PCA + reset']))
L+=['\n**7b. Attack sets: recall on attack windows / false alarms on pre-attack windows of the same recordings**\n','| Attack set | Windows | gate-count | gated-novelty | novelty (no gate) | PCA | PCA + reset |','|---|---|---|---|---|---|---|']
for a,r in GV['attack'].items(): L.append('| %s | %d | '%(a,r['windows'])+' | '.join(('%.2f / %.2f'%(r[n]['recall'],r[n]['pre_fpr'])) if n in r else 'n/a' for n in ['gate-count','gated-novelty','novelty','PCA','PCA + reset'])+' |')
S=GE['summary']; rl=GE['random_lists']
L+=['\n**7c. Controls for the gate (macro over 18 attack sets; segment = attack interval, length-matched normal segments)**\n','| Gate | Largest false-alarm rate over the seven conditions | Mean segment recall | Mean segment F1 (200:150) |','|---|---|---|---|']
for k,lab in [('semantic_gate','fixed list (all four categories)'),('only_privilege','privilege calls only'),('only_process','process calls only'),('only_namespace','namespace calls only'),('all_events','all events (no gate)')]:
    L.append('| %s | %.3f | %.2f | %.2f |'%(lab,S[k]['max_fpr'],S[k]['macro_segment_recall'],S[k]['mean_segment_f1']))
L.append('| 1000 random lists of %d event types | median %.3f (5th-95th pct %.3f-%.3f) | median %.2f | median %.2f |'%(GE['n_gate_types'],rl['max_fpr_quartiles'][2],rl['max_fpr_quartiles'][0],rl['max_fpr_quartiles'][4],rl['macro_segment_recall_quartiles'][2],rl['mean_f1_quartiles'][2]))
L+=['\nShare of random lists that match the fixed list on both false alarms and F1: %.3f.\n'%rl['frac_both'],
    'Caveats. (1) Detection in the application-level sets is the helper call of Table 6, for every detector in this table. (2) In the cloud-level sets the gated events come from creating or entering containers (kubectl apply / run / exec, docker run, minikube ssh), which is how those attacks are delivered in the scripts; part of that is also collection machinery. (3) With a label-free threshold reset the learned detector reaches similar false-alarm rates; the gate\'s advantage is that it needs no data from the new environment. (4) The fixed list was written by hand on 20 Nov; the list rated by an open model (colab_step3) replaces it.\n']
t=open('TABLES.md').read(); i=t.find('\n## Table 6.'); t=t[:i] if i>=0 else t.rstrip('\n')+'\n'
open('TABLES.md','w').write(t+'\n'.join(L)); print('\n'.join(L[:16]))
