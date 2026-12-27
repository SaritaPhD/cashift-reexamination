"""Numpy-only helpers for the CAShift GPU notebook (items 2 and 3). No torch in this file."""
import numpy as np, json, os

INTERNAL = (234, 324, 354, 358)            # event types Sysdig does not print
NORMAL = {'Base': 'wordpress-6-containerd-runc', 'App1': 'jinja-2-containerd-runc',
          'App2': 'joomla-3-containerd-runc', 'Ver1': 'wordpress-4-containerd-runc',
          'Ver2': 'wordpress-5-containerd-runc', 'Arch1': 'wordpress-6-containerd-gvisor',
          'Arch2': 'wordpress-6-crio-runc'}
CHUNK = 80                                  # events per BERT chunk (authors' window_size)

def load_vocab(path):
    """token id -> the event name Sysdig prints (no direction), as the authors' logs contain it."""
    v = json.load(open(path)); table = ['syscall'] * 2048
    for k, e in v.items():
        table[int(k)] = e['name']
    return table

def load_recordings(data_dir, extra_dir, kind, name, first=None, last=None):
    """List of recordings: dict(id, tok int32[n], ms uint16[n]) with internal events removed and
    generic system calls replaced by their own token (512 + 2*ppm + direction)."""
    d = np.load(os.path.join(data_dir, kind, name + '.npz'))
    g = np.load(os.path.join(extra_dir, 'generic', kind, name + '.npz'))
    assert np.array_equal(d['ids'], g['ids']), 'main export and supplement disagree'
    code = d['code'].astype(np.int32); ms = d['ms']; off = d['offsets']
    tok = code.copy(); m = code < 2
    assert int(m.sum()) == len(g['ppm']), 'generic event count mismatch'
    tok[m] = 512 + 2 * g['ppm'].astype(np.int32) + code[m]
    keep = ~np.isin(code, INTERNAL)
    idx = list(range(len(off) - 1))
    if first is not None or last is not None:
        sel = (idx[:first] if first else []) + (idx[-last:] if last else [])
        idx = sel
    recs = []
    for i in idx:
        sl = slice(off[i], off[i + 1]); k = keep[sl]
        recs.append(dict(id=int(d['ids'][i]), tok=tok[sl][k], ms=ms[sl][k]))
    return recs

def chunk_bounds(n_events, size=CHUNK):
    """Start index of every chunk; the last chunk may be shorter (as in the authors' code)."""
    return np.arange(0, n_events, size)

def chunk_times(rec, size=CHUNK):
    s = chunk_bounds(len(rec['tok']), size); e = np.minimum(s + size, len(rec['tok'])) - 1
    return rec['ms'][s].astype(np.int64), rec['ms'][e].astype(np.int64)

def logs_fixed(n_chunks, per=125):
    """Authors' training logs: consecutive 10,000-event slices (125 chunks)."""
    return [(a, a + per) for a in range(0, n_chunks - per + 1, per)]

def logs_random(n_chunks, rng, lo=63, hi=188):
    """Authors' normal test logs: consecutive slices of random length 5,000-15,000 events."""
    out = []; a = 0
    while True:
        L = int(rng.integers(lo, hi + 1))
        if a + L > n_chunks: break
        out.append((a, a + L)); a += L
    return out

def attack_equalised(n_chunks, start_chunk, rng, mode, lo=63, hi=188):
    """Cut an attack recording to the same length distribution as a normal test log.
    mode 'random': anywhere in the recording. mode 'attack': the slice contains the Attack Start chunk."""
    L = min(int(rng.integers(lo, hi + 1)), n_chunks)
    if mode == 'random':
        a = int(rng.integers(0, n_chunks - L + 1))
    else:
        end = min(n_chunks, start_chunk + L); a = max(0, end - L)
        a = min(a, start_chunk)
    return a, a + L

def auc(neg, pos):
    neg = np.asarray(neg, float); pos = np.asarray(pos, float)
    if len(neg) == 0 or len(pos) == 0: return float('nan')
    s = np.r_[neg, pos]; u, inv = np.unique(s, return_inverse=True); r = s.argsort().argsort() + 1.0
    rs = np.zeros(len(u)); cn = np.zeros(len(u)); np.add.at(rs, inv, r); np.add.at(cn, inv, 1); r = (rs / cn)[inv]
    return float((r[len(neg):].sum() - len(pos) * (len(pos) + 1) / 2) / (len(neg) * len(pos)))

def prf(neg, pos, thr):
    neg = np.asarray(neg); pos = np.asarray(pos)
    tp = float((pos > thr).sum()); fp = float((neg > thr).sum()); fn = float((pos <= thr).sum())
    p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
    return dict(precision=p, recall=r, f1=2 * p * r / (p + r) if p + r else 0.0, fpr=fp / max(len(neg), 1))

def best_f1_threshold(neg, pos):
    """The authors' evaluation: the threshold that maximises F1 on the labelled test set."""
    neg = np.asarray(neg, float); pos = np.asarray(pos, float); best = (-1.0, None)
    for t in np.unique(np.r_[neg, pos]):
        f = prf(neg, pos, t - 1e-12)['f1']
        if f > best[0]: best = (f, float(t - 1e-12))
    return best[1]

def spearman(x, y):
    x = np.asarray(x, float); y = np.asarray(y, float)
    rx = x.argsort().argsort().astype(float); ry = y.argsort().argsort().astype(float)
    rx -= rx.mean(); ry -= ry.mean(); d = np.sqrt((rx ** 2).sum() * (ry ** 2).sum())
    return float((rx * ry).sum() / d) if d else float('nan')

def window_labels(start_ms, end_ms, t_start, t_stop, dur, margin=0.3):
    """Label each chunk of an attack recording: 0 PRE, 1 MARKER, 2 ATTACK, -1 unused.
    t_start/t_stop/dur in seconds (t_stop may be None)."""
    lab = np.full(len(start_ms), -1, int); s = t_start * 1000.0
    e = (t_stop if t_stop is not None else dur - 0.5) * 1000.0; m = margin * 1000.0
    lab[(start_ms >= m) & (end_ms <= s - m)] = 0
    lab[(end_ms >= s - 100) & (start_ms <= s + 100)] = 1
    lab[(start_ms >= s + m) & (end_ms <= e - m)] = 2
    return lab

class PCARes:
    """Reference detector (same as the paper's simple baseline, on embeddings)."""
    def fit(self, X, var=0.95):
        X = np.asarray(X, np.float64); self.mu = X.mean(0); self.sd = X.std(0) + 1e-3; Z = (X - self.mu) / self.sd
        U, S, Vt = np.linalg.svd(Z, full_matrices=False); e = S ** 2
        self.k = int(np.searchsorted(np.cumsum(e) / e.sum(), var)) + 1; self.V = Vt[:self.k]; return self
    def score(self, X):
        Z = (np.asarray(X, np.float64) - self.mu) / self.sd; R = Z - (Z @ self.V.T) @ self.V; return (R ** 2).sum(1)
