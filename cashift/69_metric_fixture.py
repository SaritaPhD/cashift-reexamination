"""Small test cases for `eval_metrics` of the released CAShift code (Benchmark/test_auto.py, lines
35-63 at commit b9917fe). No dataset and no GPU are needed.

The function does three separate things:
  lines 37-41  if the AUC on the labelled test data is below 0.5, negate the scores and the threshold;
  lines 43-47  if no threshold is supplied (-1), choose the one with the best F1 on the test labels;
  lines 54-58  if the threshold is negative, replace recall by 1 - recall and precision by a formula.

With recall r and precision p before the replacement, lines 55-58 return
  r' = 1 - r,   p' = (1 - r) / (2 - r - r/p),   F' = 2 p' r' / (p' + r').
The precision of the complemented predictions would be (1 - r) / (1 + N/P - r/p) for P attack and
N normal logs. The two agree only if N/P = 1 - r, for example for P = N and r = 0. In general p' is
not the precision of any set of predictions: it can be negative, larger than 1 or 0/0.

Part 1 checks this algebra with exact fractions. Part 2 runs score lists through a numpy copy of
the function. If scikit-learn is installed and the path of CAShift-master.zip is given as the
first argument, part 2 also runs the original function, taken unchanged from the archive, and
compares the two.

usage: python3 69_metric_fixture.py [CAShift-master.zip]
Writes results/metric_fixture.json.
"""
import sys, os, json, math, ast, zipfile
from fractions import Fraction as Q
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))

# ------------------------------------------------------------------ part 1: algebra
def replacement(P, N, tp, fp):
    """lines 55-58 for a rule with tp true and fp false positives (needs tp > 0)"""
    p = Q(tp, tp + fp); r = Q(tp, P); rr = 1 - r; pp = rr / (2 - r - r / p)
    return pp, rr, 2 * pp * rr / (pp + rr)

def complement_f1(P, N, tp, fp):
    """ordinary F1 of the complemented predictions"""
    return Q(2 * (P - tp), 2 * (P - tp) + (N - fp) + tp)

assert replacement(200, 150, 1, 1)[2] == Q(2, 3)                       # nearly nothing flagged: 2/3
assert complement_f1(200, 150, 1, 1) == Q(398, 548)                    # ordinary F1 of the same rule: 0.726
assert replacement(10, 119, 1, 19) == (Q(-9), Q(9, 10), Q(2))          # "precision" -9, "F1" 2
assert complement_f1(10, 119, 1, 19) == Q(18, 119)
for P, N in [(100, 100), (200, 150), (10, 1500)]:                      # the value 2/3 does not depend on N
    assert abs(float(replacement(P, N, 1, 1)[2]) - 2 / 3) < 0.02 or P < 50
ALG = [dict(P=P, N=N, TP=tp, FP=fp, released_precision=float(replacement(P, N, tp, fp)[0]), released_recall=float(replacement(P, N, tp, fp)[1]),
            released_f1=float(replacement(P, N, tp, fp)[2]), f1_of_complemented_predictions=float(complement_f1(P, N, tp, fp)))
       for P, N, tp, fp in [(200, 150, 1, 1), (10, 119, 1, 19), (100, 100, 1, 1), (10, 1500, 1, 1), (200, 150, 100, 75)]]

# ------------------------------------------------------------------ part 2: the function on score lists
def auc(y, s):
    y = np.asarray(y); s = np.asarray(s, float); r = s.argsort().argsort() + 1.0
    u, inv = np.unique(s, return_inverse=True); rs = np.zeros(len(u)); cn = np.zeros(len(u))
    np.add.at(rs, inv, r); np.add.at(cn, inv, 1); r = (rs / cn)[inv]; n1 = int(y.sum()); n0 = len(y) - n1
    return float((r[y == 1].sum() - n1 * (n1 + 1) / 2) / (n0 * n1))

def prf(y, pred):
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum()); P = int((y == 1).sum())
    pr = np.float64(tp / (tp + fp)) if tp + fp else np.float64(0.0); rc = np.float64(tp / P)
    return pr, rc, (np.float64(2 * pr * rc / (pr + rc)) if pr + rc else np.float64(0.0)), tp, fp

def eval_metrics_copy(y_true, y_pred, threshold=-1):
    """numpy copy of the released function; also returns the ordinary metrics of the predictions it made"""
    y = np.asarray(y_true); s = np.asarray(y_pred, float); a = auc(y, s); inverted = False
    if a < 0.5:
        s = -s; a = auc(y, s); threshold = -threshold if threshold != -1 else threshold; inverted = True
    if threshold == -1:
        cand = [(prf(y, s >= t), t) for t in np.unique(s)]
        (pr, rc, f, tp, fp), threshold = max(cand, key=lambda c: (c[0][2], -c[1]))
    else:
        pr, rc, f, tp, fp = prf(y, s > threshold)
    std = dict(precision=float(pr), recall=float(rc), f1=float(f), TP=tp, FP=fp)
    replaced = False
    if threshold < 0:
        with np.errstate(all='ignore'):
            pre = rc; rc = 1 - rc; pr = rc * 100 / ((100 - 100 * pre / pr + 1e-50) + 100 * rc); f = 2 * (pr * rc) / (pr + rc + 1e-50)
        replaced = True
    return dict(auc=a, precision=float(pr), recall=float(rc), f1=float(f), threshold=float(threshold), inverted=inverted, replaced=replaced, standard=std)

def original_function(zip_path):
    """`eval_metrics` exactly as in the archive, or None if scikit-learn or the archive is missing"""
    try:
        from sklearn import metrics
    except Exception:
        return None
    if not zip_path or not os.path.exists(zip_path): return None
    z = zipfile.ZipFile(zip_path); name = [n for n in z.namelist() if n.endswith('Benchmark/test_auto.py')][0]
    src = z.read(name).decode(); node = [n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == 'eval_metrics'][0]
    code = '\n'.join(src.splitlines()[node.lineno - 1:node.end_lineno])
    class Log:                                   # the function only writes two lines to its logger
        def info(self, *a, **k): pass
    env = {'metrics': metrics, 'np': np, 'print': lambda *a, **k: None}
    exec(code, env); f = env['eval_metrics']
    def run(y, s, thr=-1):
        import warnings
        with warnings.catch_warnings(), np.errstate(all='ignore'):
            warnings.simplefilter('ignore')
            try:
                a, p, r, f1, t = f(Log(), list(y), list(s), threshold=thr)
                return dict(auc=float(a), precision=float(p), recall=float(r), f1=float(f1), threshold=float(t))
            except ZeroDivisionError:
                return dict(error='ZeroDivisionError')
    return run

def case(name, pos, neg, thr=-1, note=''):
    y = [0] * len(neg) + [1] * len(pos); s = list(neg) + list(pos); return dict(name=name, y=y, s=s, thr=thr, note=note)

rng = np.random.default_rng(0)
CASES = [
    case('ordinary scores, threshold chosen by the function', rng.normal(2, 1, 200), rng.normal(0, 1, 150), note='no inversion, no replacement'),
    case('inverted scores with a supplied threshold', rng.normal(0, 1, 200), rng.normal(3, 1, 150), thr=1.5, note='AUC below 0.5: scores and threshold negated, threshold negative, replacement applied'),
    case('negative threshold without inversion', [-1.0] + [-2.0] * 9, [-1.2] * 19 + [-3.0] * 100, thr=-1.5, note='scores are not inverted; the replacement is applied because the threshold is negative; 1 of 10 attack and 19 of 119 normal logs are above it'),
    case('inverted scores, perfect separation', [0.0] * 20, [1.0] * 30, thr=0.5, note='after inversion every attack log and no normal log is above the threshold; the ordinary F1 of 1 is replaced by 0'),
    case('inverted scores, almost nothing above the threshold', [5.0] * 199 + [0.0], [6.0] * 149 + [1.0], thr=4.0, note='after inversion one attack and one normal log are above the threshold; the replacement returns 2/3'),
    case('inverted scores, nothing above the threshold', [5.0] * 20, [6.0] * 30, thr=4.0, note='after inversion no log is above the threshold: the formula divides 0 by 0'),
    case('tied scores', [1.0] * 50 + [0.0] * 50, [1.0] * 50 + [0.0] * 50, note='AUC exactly 0.5'),
    case('scores that are negative by nature, threshold chosen by the function', rng.normal(-2, 1, 200), rng.normal(-4, 1, 150), note='a detector whose scores are log-likelihoods: the chosen threshold is negative'),
]
orig = original_function(sys.argv[1] if len(sys.argv) > 1 else None)
OUT = {'algebra': ALG, 'cases': [], 'original_function_run': orig is not None}; worst = 0.0
for c in CASES:
    r = eval_metrics_copy(c['y'], c['s'], c['thr']); st = r['standard']
    assert 0 <= st['precision'] <= 1 and 0 <= st['recall'] <= 1 and 0 <= st['f1'] <= 1          # ordinary metrics are always valid
    valid = all(math.isfinite(r[k]) and 0 <= r[k] <= 1 for k in ('precision', 'recall', 'f1'))
    row = dict(name=c['name'], note=c['note'], attack_logs=int(sum(c['y'])), normal_logs=int(len(c['y']) - sum(c['y'])), supplied_threshold=c['thr'],
               inverted=r['inverted'], replaced=r['replaced'], released_output=dict(precision=r['precision'], recall=r['recall'], f1=r['f1']),
               released_output_is_a_valid_metric=valid, ordinary_metrics_of_the_same_predictions=st)
    if orig:
        o = orig(c['y'], c['s'], c['thr']); row['original_function'] = o
        if 'error' not in o:
            for k in ('precision', 'recall', 'f1'):
                a, b = o[k], r[k]
                if not (math.isnan(a) and math.isnan(b)): worst = max(worst, abs(a - b))
    OUT['cases'].append(row)
    print('%-62s inverted %-5s replaced %-5s | released P %8.3f R %6.3f F1 %6.3f %s| ordinary P %.3f R %.3f F1 %.3f%s' % (
        c['name'], r['inverted'], r['replaced'], r['precision'], r['recall'], r['f1'], '(not valid) ' if not valid else '            ',
        st['precision'], st['recall'], st['f1'], (' | original: ' + json.dumps(row['original_function'])) if orig else ''))
if orig:
    OUT['max_abs_difference_copy_vs_original'] = worst; print('largest difference between the copy and the original function: %.1e' % worst)
else:
    print('original function not run (needs scikit-learn and the path of CAShift-master.zip)')
os.makedirs(os.path.join(HERE, 'results'), exist_ok=True)
prev = os.path.join(HERE, 'results', 'metric_fixture.json')
if not orig and os.path.exists(prev):                                  # keep an earlier comparison with the original function
    old = json.load(open(prev))
    if old.get('original_function_run'): OUT = old
json.dump(OUT, open(prev, 'w'), indent=1)
print('algebra checks passed; written results/metric_fixture.json')
