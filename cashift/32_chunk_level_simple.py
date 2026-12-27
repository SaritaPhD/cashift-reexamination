"""Same unit, same recordings, same labels and splits as item 3 of the GPU notebook (80-event chunks
of the first 20 recordings per attack set), but with the simple detector: PCA residual on the
event-name frequencies of each chunk instead of BERT embeddings + AE/VAE."""
import numpy as np, json, os, sys
sys.path.insert(0, '.'); import cashift_colab_lib as L
P = os.path.expandvars('$HOME/mnt/paper_2_idea'); D = P + '/colab_data'; X = P + '/colab_data_extra'
mk = json.load(open(D + '/attack_markers.json')); ATT = sorted(mk); NW = 20; rng = np.random.default_rng(0)
V = 1536
def chunk_counts(tok):
    n = len(tok); nc = (n + L.CHUNK - 1) // L.CHUNK; idx = np.arange(n) // L.CHUNK
    return np.bincount(idx * V + tok, minlength=nc * V).reshape(nc, V).astype(np.float32)
data = {}
for a in ATT:
    out = []
    for r in L.load_recordings(D, X, 'attacks', a, first=NW):
        i = mk[a]['ids'].index(r['id']); s, e = L.chunk_times(r)
        lab = L.window_labels(s, e, mk[a]['start'][i], mk[a]['stop'][i], mk[a]['dur'][i]); sel = np.where(lab >= 0)[0]
        att = sel[lab[sel] == 2]
        if len(att) > 150:
            drop = rng.choice(att, len(att) - 150, replace=False); sel = np.setdiff1d(sel, drop)
        C = chunk_counts(r['tok'])[sel]; out.append((C, lab[sel]))
    data[a] = out
used = np.zeros(V, bool)
for a in ATT:
    for C, l in data[a]: used |= C.sum(0) > 0
cols = np.where(used)[0]; print('event names in use:', len(cols))
def feats(C): C = C[:, cols]; return np.log1p(C / np.maximum(C.sum(1, keepdims=True), 1) * 100)
def collect(pairs, lab):
    o = [feats(C[l == lab]) for C, l in pairs if (l == lab).any()]; return np.concatenate(o) if o else np.zeros((0, len(cols)), np.float32)
class PCA:
    def fit(s, A, var=0.95):
        s.keep = A.std(0) > 0; A = A[:, s.keep]; s.mu = A.mean(0); s.sd = A.std(0) + 0.05; Z = (A - s.mu) / s.sd
        Z = Z.astype(np.float64); w, Q = np.linalg.eigh(Z.T @ Z); o = np.argsort(-w); e = np.maximum(w[o], 0); Vt = Q[:, o].T
        s.k = int(np.searchsorted(np.cumsum(e) / e.sum(), var)) + 1; s.V = Vt[:s.k]; return s
    def score(s, A):
        ex = (A[:, ~s.keep] ** 2).sum(1); Z = (A[:, s.keep] - s.mu) / s.sd; R = Z - (Z @ s.V.T) @ s.V; return (R ** 2).sum(1) + ex / 0.05 ** 2
R = {}
for mode in ('same_set', 'held_out_set'):
    R[mode] = {}
    for a in ATT:
        if mode == 'same_set': tr, te = data[a][:12], data[a][12:]
        else: tr, te = [p for b in ATT if b != a for p in data[b]], data[a]
        Ptr = collect(tr, 0); Pte = collect(te, 0); Mte = collect(te, 1); Ate = collect(te, 2)
        if len(Ptr) > 40000: Ptr = Ptr[np.random.default_rng(0).choice(len(Ptr), 40000, replace=False)]
        m = PCA().fit(Ptr); sn = m.score(Pte)
        R[mode][a] = dict(auc_attack=L.auc(sn, m.score(Ate)) if len(Ate) else float('nan'), auc_marker=L.auc(sn, m.score(Mte)), n_pre_test=int(len(Pte)), n_attack_test=int(len(Ate)))
    v = np.array([r['auc_attack'] for r in R[mode].values()]); v = v[~np.isnan(v)]; k = np.array([r['auc_marker'] for r in R[mode].values()])
    print('%s: attack AUC median %.3f, <0.75 in %d of %d, >0.95 in %d | marker AUC median %.3f, min %.3f' % (mode, np.median(v), (v < 0.75).sum(), len(v), (v > 0.95).sum(), np.median(k), k.min()))
    print('   ' + '  '.join('%s %s/%.2f' % (a.replace('CVE-', ''), 'n/a' if r['auc_attack'] != r['auc_attack'] else '%.2f' % r['auc_attack'], r['auc_marker']) for a, r in R[mode].items()))
json.dump(R, open('chunk_level_simple_results.json', 'w'), indent=1)
