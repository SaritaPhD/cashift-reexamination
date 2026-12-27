"""Inputs of the model tests of step 9, one row per test log, and intervals from resampled recordings.

The notebook colab_step9 cut the normal test recordings into logs with a fixed random seed. This
script repeats those draws without the models, so that every saved score can be traced to its
source recording: condition or attack set, recording, first chunk, number of chunks and events.
It checks the reconstruction against the saved results (number of logs per condition and the rank
correlation of score and length that the notebook stored), then reports

  * the length of the inputs the models actually received, and how well a rule that looks only
    at the number of chunks separates the classes on exactly these inputs;
  * for the label-free threshold, the false-alarm rate per normal recording and 95% intervals
    from resampling recordings (eight per normal condition, ten per attack set), averaged over seeds.

Needs colab_data, colab_data_extra, colab_data_full and results/gpu_step9.
Writes results/input_manifest.csv and results/input_audit.json.
"""
import sys, os, json, glob, numpy as np

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.join(HERE, '..')
DATA, EXTRA, FULL = (os.path.join(ROOT, d) for d in ('colab_data', 'colab_data_extra', 'colab_data_full'))
sys.path.insert(0, EXTRA)
import cashift_colab_lib as L

G = os.path.join(HERE, 'results', 'gpu_step9'); R = json.load(open(os.path.join(G, 'step9_results.json')))
N_TEST_REC, ATT_FULL, SEED, B = 8, 20, 0, 2000
nch = lambda r: len(L.chunk_bounds(len(r['tok'])))

# ---- the recordings, as in the notebook
base = []
for f in sorted(glob.glob(os.path.join(FULL, 'base_part*.npz'))):
    d = np.load(f); off = d['offsets']; ids = d['ids']; tk = d['tok']
    base += [dict(id=int(ids[i]), tok=tk[off[i]:off[i + 1]]) for i in range(len(off) - 1)]
base.sort(key=lambda r: r['id'])
test_recs = {'Base': base[-N_TEST_REC:]}
for cond, nm in L.NORMAL.items():
    if cond != 'Base': test_recs[cond] = L.load_recordings(DATA, EXTRA, 'normal', nm, last=N_TEST_REC)
ATTACKS = sorted(json.load(open(os.path.join(DATA, 'attack_markers.json'))).keys())
att_recs = {a: L.load_recordings(DATA, EXTRA, 'attacks', a, first=ATT_FULL) for a in ATTACKS}

# ---- the same draws as the notebook
rng = np.random.default_rng(SEED); normal = {}
for cond in test_recs:
    logs = []
    for r in test_recs[cond]:
        n = nch(r); logs += [(r['id'], a, b, min(b * L.CHUNK, len(r['tok'])) - a * L.CHUNK) for a, b in L.logs_random(n, rng)]
    idx = rng.permutation(len(logs))[:150]; normal[cond] = [logs[j] for j in idx]
attack = [(a, r['id'], nch(r), len(r['tok'])) for a in ATTACKS for r in att_recs[a]]
first10 = np.array([i % ATT_FULL < 10 for i in range(len(attack))])

# ---- checks against the saved results
key = 'VAE_train60_seed0'; d = np.load(os.path.join(G, 'scores_%s.npz' % key))
for c in normal: assert len(normal[c]) == len(d['normal_' + c]), (c, len(normal[c]), len(d['normal_' + c]))
rho = L.spearman(np.r_[d['normal_Base'], d['attack']], np.array([b - a for _, a, b, _ in normal['Base']] + [n for _, _, n, _ in attack]))
# The stored rank correlation breaks ties by sort order, which differs between machines, so it is
# compared with a tolerance. A sharper check: with 60 training recordings the VAE score is almost
# a function of length, so within every condition score and number of chunks must rank alike.
assert abs(rho - R[key]['spearman_score_vs_log_length']) < 1e-3, (rho, R[key]['spearman_score_vs_log_length'])
def rank(x):
    x = np.asarray(x, float); u, inv, cnt = np.unique(x, return_inverse=True, return_counts=True); return ((np.cumsum(cnt) - (cnt - 1) / 2.0))[inv]
within = {c: float(np.corrcoef(rank(d['normal_' + c]), rank([b - a for _, a, b, _ in normal[c]]))[0, 1]) for c in normal}
assert min(within.values()) > 0.9, within
print('score and chunk count rank alike within each condition (VAE, 60 recordings):', {c: round(v, 3) for c, v in within.items()})
print('reconstruction agrees with the saved results: logs per condition', {c: len(v) for c, v in normal.items()}, '| rank correlation %.4f' % rho)

rows = ['label,condition_or_set,recording,first_chunk,chunks,events,in_pooled_test']
for c, v in normal.items(): rows += ['normal,%s,%d,%d,%d,%d,1' % (c, rid, a, b - a, ev) for rid, a, b, ev in v]
rows += ['attack,%s,%d,0,%d,%d,%d' % (a, rid, n, ev, int(first10[i])) for i, (a, rid, n, ev) in enumerate(attack)]
open(os.path.join(HERE, 'results', 'input_manifest.csv'), 'w').write('\n'.join(rows) + '\n')

ach = np.array([n for _, _, n, _ in attack]); aev = np.array([e for _, _, _, e in attack]); OUT = {'conditions': list(normal), 'check_rank_correlation_score_vs_chunks_within_condition': within}
OUT['normal_logs'] = {c: dict(logs=len(v), recordings=len({x[0] for x in v}), chunks_min=int(min(b - a for _, a, b, _ in v)), chunks_max=int(max(b - a for _, a, b, _ in v)),
                              events_min=int(min(x[3] for x in v)), events_max=int(max(x[3] for x in v))) for c, v in normal.items()}
OUT['attack_logs'] = dict(logs_pooled_test=int(first10.sum()), logs_all=len(attack), chunks_min=int(ach[first10].min()), chunks_median=int(np.median(ach[first10])), chunks_max=int(ach[first10].max()),
                          events_min=int(aev[first10].min()), events_max=int(aev[first10].max()), chunks_min_all=int(ach.min()))
OUT['chunk_count_rule'] = {c: dict(auc=L.auc(np.array([b - a for _, a, b, _ in v]), ach[first10]), normal_logs_as_long_as_the_shortest_attack_log=int(sum(b - a >= ach[first10].min() for _, a, b, _ in v)))
                           for c, v in normal.items()}
print('chunks per normal log %d-%d | per attack log %d-%d (median %d) | chunk-count rule AUC %s' % (
    min(v['chunks_min'] for v in OUT['normal_logs'].values()), max(v['chunks_max'] for v in OUT['normal_logs'].values()), OUT['attack_logs']['chunks_min'], OUT['attack_logs']['chunks_max'],
    OUT['attack_logs']['chunks_median'], {c: round(v['auc'], 4) for c, v in OUT['chunk_count_rule'].items()}))

# ---- label-free threshold: per recording and with intervals from resampled recordings
def cluster_draws(groups, rng):
    """indices of logs after resampling whole recordings"""
    ks = list(groups); pick = rng.integers(0, len(ks), len(ks)); return np.concatenate([groups[ks[j]] for j in pick])
rng = np.random.default_rng(1); OUT['label_free_threshold'] = {}
ngroups = {c: {} for c in normal}
for c, v in normal.items():
    for j, x in enumerate(v): ngroups[c].setdefault(x[0], []).append(j)
    ngroups[c] = {k: np.array(g) for k, g in ngroups[c].items()}
a_idx = np.where(first10)[0]; aset = np.array([attack[i][0] for i in a_idx])
for m in ('VAE', 'AE'):
    for size in (60, 165, 400, 1067):
        keys = sorted(k for k in R if k.startswith('%s_train%d_' % (m, size)))
        if not keys: continue
        S = []
        for k in keys:
            d = np.load(os.path.join(G, 'scores_%s.npz' % k)); thr = float(np.quantile(d['validation'], 0.99))
            S.append(({c: d['normal_' + c] > thr for c in normal}, d['attack'][a_idx] > thr))
        res = {}
        for c in normal:
            per_rec = {int(k): float(np.mean([s[0][c][g].mean() for s in S])) for k, g in ngroups[c].items()}
            fpr = float(np.mean([s[0][c].mean() for s in S])); rec = float(np.mean([s[1].mean() for s in S])); bf = []; bF = []; br = []
            for _ in range(B):
                gi = cluster_draws(ngroups[c], rng); ai = np.concatenate([rng.choice(np.where(aset == a)[0], 10) for a in ATTACKS]); f_ = []; F_ = []; r_ = []
                for nf, af in S:
                    fp = nf[c][gi].sum(); tp = af[ai].sum(); f_.append(fp / len(gi)); r_.append(tp / len(ai)); F_.append(2 * tp / (2 * tp + fp + (len(ai) - tp)) if tp else 0.0)
                bf.append(np.mean(f_)); bF.append(np.mean(F_)); br.append(np.mean(r_))
            tp = np.mean([s[1].sum() for s in S]); fp = np.mean([s[0][c].sum() for s in S]); P = len(a_idx)
            res[c] = dict(false_alarm_rate=fpr, false_alarm_rate_ci=[float(np.percentile(bf, 2.5)), float(np.percentile(bf, 97.5))], recall=rec, recall_ci=[float(np.percentile(br, 2.5)), float(np.percentile(br, 97.5))],
                          f1=float(np.mean([2 * s[1].sum() / (2 * s[1].sum() + s[0][c].sum() + (P - s[1].sum())) if s[1].sum() else 0.0 for s in S])), f1_ci=[float(np.percentile(bF, 2.5)), float(np.percentile(bF, 97.5))],
                          false_alarm_rate_per_recording_min=min(per_rec.values()), false_alarm_rate_per_recording_max=max(per_rec.values()), recordings=len(per_rec), logs=len(normal[c]))
        OUT['label_free_threshold']['%s_%d' % (m, size)] = dict(seeds=len(keys), **res)
        print('%s %4d | false alarms %s | recall %.2f [%.2f, %.2f]' % (m, size, ' '.join('%s %.2f [%.2f, %.2f] (rec. %.2f-%.2f)' % (c, res[c]['false_alarm_rate'], *res[c]['false_alarm_rate_ci'],
              res[c]['false_alarm_rate_per_recording_min'], res[c]['false_alarm_rate_per_recording_max']) for c in ('Base', 'Arch1', 'Arch2')), res['Base']['recall'], *res['Base']['recall_ci']))
json.dump(OUT, open(os.path.join(HERE, 'results', 'input_audit.json'), 'w'), indent=1)
print('written results/input_manifest.csv and results/input_audit.json')
