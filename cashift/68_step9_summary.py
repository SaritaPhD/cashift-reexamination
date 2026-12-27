"""Summary of the step-9 GPU run (results/gpu_step9): the released AE and VAE trained on 60, 165,
400 and all 1,067 Base training recordings.

The saved scores are evaluated again here so that every number uses the same test mix as the
rest of the study: the first 10 recordings of each attack set (200 attack logs) against the
normal test logs of each condition. `eval_metrics` follows Benchmark/test_auto.py line by line
with numpy numbers, so a division by zero gives nan as it does with the library version pinned
by the release. With all 20 recordings per set the function reproduces the values the notebook
printed (checked below).

For every run and condition four results are kept apart: the output of the released function; the
ordinary metrics of the rule 'score above the Base threshold' in the original score direction;
the ordinary metrics after the function's inversion and before its replacement of recall and
precision; and the ordinary metrics at a threshold from Base validation logs only.

Writes results/step9_summary.json and results/step9_metrics_by_run.csv (one row per run and
condition with the confusion counts).
"""
import json, os, glob, numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
G = os.path.join(HERE, 'results', 'gpu_step9')
C = ['Base', 'App1', 'App2', 'Ver1', 'Ver2', 'Arch1', 'Arch2']
PUB = {'VAE': [.9897, .9344, .9287, .9422, .8397, .6683, .6865], 'AE': [.9409, .8970, .8973, .8123, .7733, .6140, .6261]}
SIZES = [60, 165, 400, 1067]
N_SETS, PER_SET = 20, 20


def auc(neg, pos):
    s = np.r_[neg, pos]; r = s.argsort().argsort() + 1.0
    u, inv = np.unique(s, return_inverse=True); rs = np.zeros(len(u)); cn = np.zeros(len(u))
    np.add.at(rs, inv, r); np.add.at(cn, inv, 1); r = (rs / cn)[inv]
    return float((r[len(neg):].sum() - len(pos) * (len(pos) + 1) / 2) / (len(neg) * len(pos)))


def prf(y, p):
    tp = (p & (y == 1)).sum(); fp = (p & (y == 0)).sum()
    pr = np.float64(tp / (tp + fp)) if tp + fp else np.float64(0.0)
    rc = np.float64(tp / (y == 1).sum())
    return pr, rc, np.float64(2 * pr * rc / (pr + rc)) if pr + rc else np.float64(0.0)


def eval_metrics(neg, pos, threshold=-1, rewrite=True):
    y = np.r_[np.zeros(len(neg)), np.ones(len(pos))]; s = np.r_[neg, pos].astype(float)
    a = auc(s[y == 0], s[y == 1]); inverted = False
    if a < 0.5:                                                   # lines 36-40
        s = -s; a = auc(s[y == 0], s[y == 1]); threshold = -threshold if threshold != -1 else threshold; inverted = True
    if threshold == -1:                                           # lines 43-47: best F1 on the labelled test set
        cand = [(prf(y, s >= t), t) for t in np.unique(s)]
        (pr, rc, f), threshold = max(cand, key=lambda c: (c[0][2], -c[1]))
    else:
        pr, rc, f = prf(y, s > threshold)
    rewritten = False
    if rewrite and threshold < 0:                                 # lines 53-58
        with np.errstate(all='ignore'):
            pre = rc; rc = 1 - rc
            pr = rc * 100 / ((100 - 100 * pre / pr + 1e-50) + 100 * rc)
            f = 2 * (pr * rc) / (pr + rc + 1e-50)
        rewritten = True
    return dict(auc=a, precision=float(pr), recall=float(rc), f1=float(f), threshold=float(threshold), inverted=inverted, rewritten=rewritten)


def released(S, att, rewrite=True):
    base = eval_metrics(S['Base'], att, rewrite=rewrite); row = {'Base': base}
    for c in C[1:]:
        row[c] = eval_metrics(S[c], att, base['threshold'], rewrite=rewrite)
    return row


def std(neg, pos, thr, invert=False, ge=False):
    """ordinary confusion-matrix metrics of the rule 'score above the threshold' (after negating scores and threshold if invert)"""
    a, b, t = (-pos, -neg, -thr) if invert else (pos, neg, thr)
    tp = int((a >= t).sum() if ge else (a > t).sum()); fp = int((b >= t).sum() if ge else (b > t).sum()); P = len(pos); N = len(neg)
    pr = tp / (tp + fp) if tp + fp else 0.0; rc = tp / P
    return dict(P=P, N=N, TP=tp, FP=fp, FN=P - tp, TN=N - fp, precision=pr, recall=rc, f1=2 * pr * rc / (pr + rc) if pr + rc else 0.0)


def status(r):
    if not r['rewritten']: return 'ordinary metric'
    if not all(np.isfinite([r['precision'], r['recall'], r['f1']])): return 'replaced: undefined'
    return 'replaced: inside 0-1' if all(0 <= r[k] <= 1 for k in ('precision', 'recall', 'f1')) else 'replaced: outside 0-1'


def plain(neg, pos, thr):
    tp = int((pos > thr).sum()); fp = int((neg > thr).sum()); pr = tp / max(tp + fp, 1); rc = tp / len(pos)
    return dict(recall=rc, fpr=fp / len(neg), f1=2 * pr * rc / (pr + rc) if pr + rc else 0.0, auc_signed=auc(neg, pos))


R = json.load(open(os.path.join(G, 'step9_results.json')))
first10 = np.array([i % PER_SET < 10 for i in range(N_SETS * PER_SET)])
set_of = np.arange(N_SETS * PER_SET) // PER_SET
runs = {}; worst = 0.0
ROWS = [['run', 'model', 'training_recordings', 'seed', 'condition', 'attack_logs', 'normal_logs', 'auc_before_inversion', 'inverted', 'replacement_applied', 'base_threshold',
         'released_precision', 'released_recall', 'released_f1', 'released_status', 'original_direction_TP', 'original_direction_FP', 'original_direction_f1',
         'after_inversion_TP', 'after_inversion_FP', 'after_inversion_f1', 'validation_threshold', 'validation_TP', 'validation_FP', 'validation_f1']]
for key in sorted(R):
    d = np.load(os.path.join(G, 'scores_%s.npz' % key)); S = {c: d['normal_' + c] for c in C}; att = d['attack']; val = d['validation']
    # check against the notebook (all 400 attack logs, sklearn implementation)
    chk = released(S, att)
    for c in C:
        a, b = chk[c]['f1'], R[key]['released, all attacks'][c]['f1']
        if not (a != a and b != b): worst = max(worst, abs(a - b))
    a10 = att[first10]
    out = {'pooled': released(S, a10), 'pooled, without lines 53-58': released(S, a10, rewrite=False)}
    bt = out['pooled']['Base']['threshold']; vt = float(np.quantile(val, 0.99)); m_, n_, sd_ = key.split('_')
    out['standard, original direction'] = {c: std(S[c], a10, bt, ge=(c == 'Base')) for c in C}
    out['standard, after the inversion'] = {c: std(S[c], a10, bt, invert=out['pooled'][c]['inverted'], ge=(c == 'Base')) for c in C}
    out['standard, validation threshold'] = {c: std(S[c], a10, vt) for c in C}
    for c in C:
        r = out['pooled'][c]; o = out['standard, original direction'][c]; i = out['standard, after the inversion'][c]; v = out['standard, validation threshold'][c]
        assert abs(i['f1'] - out['pooled, without lines 53-58'][c]['f1']) < 1e-9
        ROWS.append([key, m_, n_.replace('train', ''), sd_.replace('seed', ''), c, o['P'], o['N'], '%.4f' % auc(S[c], a10), int(r['inverted']), int(r['rewritten']), '%.6g' % bt,
                     '%.4f' % r['precision'], '%.4f' % r['recall'], '%.4f' % r['f1'], status(r), o['TP'], o['FP'], '%.4f' % o['f1'], i['TP'], i['FP'], '%.4f' % i['f1'], '%.6g' % vt, v['TP'], v['FP'], '%.4f' % v['f1']])
    per = [released(S, att[(set_of == k) & first10]) for k in range(N_SETS)]
    f = np.array([[p[c]['f1'] for c in C] for p in per])                     # sets x conditions
    out['per attack set'] = dict(
        mean_f1=[float(np.nanmean(f[:, j])) if np.isfinite(f[:, j]).any() else float('nan') for j in range(len(C))],
        entered_branch=[int(sum(p[c]['rewritten'] for p in per)) for c in C],
        undefined=[int((~np.isfinite(f[:, j])).sum()) for j in range(len(C))],
        outside_0_1=[int(((f[:, j] > 1) | (f[:, j] < 0)).sum()) for j in range(len(C))],
        max_f1=[float(np.nanmax(f[:, j])) if np.isfinite(f[:, j]).any() else float('nan') for j in range(len(C))])
    thr = float(np.quantile(val, 0.99))
    out['validation threshold'] = {c: plain(S[c], a10, thr) for c in C}
    out['flag-everything F1'] = {c: 2 * len(a10) / (2 * len(a10) + len(S[c])) for c in C}
    for nm in ('spearman_score_vs_log_length', 'repeated content, mean score by repetitions', 'logs of 125 chunks', 'score parts, signed AUC', 'training_logs'):
        if nm in R[key]: out[nm] = R[key][nm]
    out['attack recordings cut like normal logs, AUC'] = {c: (R[key]['attack recordings cut like normal logs'][c]['auc'] if not R[key]['attack recordings cut like normal logs'][c]['inverted']
                                                               else 1 - R[key]['attack recordings cut like normal logs'][c]['auc']) for c in C}
    runs[key] = out
print('largest difference to the F1 values printed by the notebook (400 attack logs): %.2e' % worst)

mean = lambda xs: float(np.nanmean(xs)) if np.isfinite(np.array(xs, float)).any() else float('nan')
SUM = {'published': PUB, 'conditions': C, 'runs': runs, 'check_against_notebook_max_abs_diff': worst}
for m in ('VAE', 'AE'):
    SUM[m] = {}
    for n in SIZES:
        ks = [k for k in runs if k.startswith('%s_train%d_' % (m, n))]; rs = [runs[k] for k in ks]
        if not rs: continue
        s = dict(seeds=len(rs), training_logs=rs[0]['training_logs'])
        for nm in ('pooled', 'pooled, without lines 53-58'):
            F = np.array([[r[nm][c]['f1'] for c in C] for r in rs])
            s[nm] = dict(f1_mean=[mean(F[:, j]) for j in range(len(C))], f1_min=np.nanmin(F, 0).tolist() if np.isfinite(F).all() else None, f1_max=np.nanmax(F, 0).tolist() if np.isfinite(F).all() else None,
                         runs_rewritten=[int(sum(r[nm][c]['rewritten'] for r in rs)) for c in C], runs_undefined=[int((~np.isfinite(F[:, j])).sum()) for j in range(len(C))])
        for nm in ('standard, original direction', 'standard, after the inversion', 'standard, validation threshold'):
            s[nm] = dict(f1_mean=[mean([r[nm][c]['f1'] for r in rs]) for c in C], recall_mean=[mean([r[nm][c]['recall'] for r in rs]) for c in C],
                         false_alarm_rate_mean=[mean([r[nm][c]['FP'] / r[nm][c]['N'] for r in rs]) for c in C])
        s['released status, runs'] = {c: {q: int(sum(status(r['pooled'][c]) == q for r in rs)) for q in ('ordinary metric', 'replaced: inside 0-1', 'replaced: outside 0-1', 'replaced: undefined')} for c in C}
        s['per attack set'] = dict(mean_f1=[mean([r['per attack set']['mean_f1'][j] for r in rs]) for j in range(len(C))],
                                   evaluations=N_SETS * len(rs),
                                   **{q: [int(sum(r['per attack set'][q][j] for r in rs)) for j in range(len(C))] for q in ('entered_branch', 'undefined', 'outside_0_1')},
                                   max_f1=[mean([np.nanmax([r['per attack set']['max_f1'][j] for r in rs])]) for j in range(len(C))])
        s['validation threshold'] = {q: [mean([r['validation threshold'][c][q] for r in rs]) for c in C] for q in ('recall', 'fpr', 'f1', 'auc_signed')}
        s['flag-everything F1'] = [rs[0]['flag-everything F1'][c] for c in C]
        s['spearman'] = mean([r['spearman_score_vs_log_length'] for r in rs])
        s['repeated content'] = {k: mean([r['repeated content, mean score by repetitions'][k] for r in rs]) for k in rs[0]['repeated content, mean score by repetitions']}
        s['logs of 125 chunks'] = {nm: dict(logs=v['logs'], sets=v.get('sets'), auc=[mean([r['logs of 125 chunks'][nm]['auc_signed'][c] for r in rs]) for c in C],
                                            auc_base_min=min(r['logs of 125 chunks'][nm]['auc_signed']['Base'] for r in rs), auc_base_max=max(r['logs of 125 chunks'][nm]['auc_signed']['Base'] for r in rs))
                                   for nm, v in rs[0]['logs of 125 chunks'].items() if 'auc_signed' in v}
        s['attack recordings cut like normal logs, AUC'] = [mean([r['attack recordings cut like normal logs, AUC'][c] for r in rs]) for c in C]
        if m == 'VAE':
            s['score parts, signed AUC'] = {nm: [mean([r['score parts, signed AUC'][nm][c] for r in rs]) for c in C] for nm in rs[0]['score parts, signed AUC']}
        SUM[m][str(n)] = s
        fm = lambda v: ' '.join('%.3f' % x for x in v)
        print('\n%s, %d training recordings, %d seeds' % (m, n, len(rs)))
        print('  released, pooled         ', fm(s['pooled']['f1_mean']), '| runs in branch', s['pooled']['runs_rewritten'], '| undefined', s['pooled']['runs_undefined'])
        print('  standard, original dir.  ', fm(s['standard, original direction']['f1_mean']))
        print('  standard, after inversion', fm(s['standard, after the inversion']['f1_mean']))
        print('  released, per attack set ', fm(s['per attack set']['mean_f1']), '| in branch', s['per attack set']['entered_branch'], '| undefined', s['per attack set']['undefined'], '| outside [0,1]', s['per attack set']['outside_0_1'])
        print('  validation threshold  F1 ', fm(s['validation threshold']['f1']), '| recall %.2f | false alarms' % s['validation threshold']['recall'][0], fm(s['validation threshold']['fpr']))
        print('  signed AUC               ', fm(s['validation threshold']['auc_signed']), '| flag-everything F1', fm(s['flag-everything F1']))
        print('  published                ', fm(PUB[m]))

open(os.path.join(HERE, 'results', 'step9_metrics_by_run.csv'), 'w').write('\n'.join(','.join(str(x) for x in r) for r in ROWS) + '\n')
# reader check
rc = json.load(open(os.path.join(G, 'reader_check.json')))
SUM['reader_check'] = rc
json.dump(SUM, open(os.path.join(HERE, 'results', 'step9_summary.json'), 'w'), indent=1)
print('\nwritten results/step9_summary.json')
