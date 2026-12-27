# Shortcut audit of other system-call attack datasets (item 1) - 19 Nov 2026

Question asked of each dataset: can attack and normal sequences be told apart without looking at
what the attack does? Rules are fitted on one part of the data and scored on a held-out part.

| Dataset (version) | Rule | Held-out result |
|---|---|---|
| CAShift (FSE 2025) | recording length outside 14.90-15.23 s | misses 1 of 2,000 attacks, flags 0 of 9,411 normals |
| DongTing, raw (12,116 attack / 6,850 normal sequences) | first 4 calls never seen at the start of a normal training sequence | flags 40.3% of attack sequences, 0.0% of normal |
| DongTing, raw | sequence length < 38 calls | balanced accuracy 0.68 (AUC of length 0.49) |
| DongTing, model-ready encoding (npz) | sequence length < 39 calls | balanced accuracy 0.85 (AUC 0.79) |
| PLAID (npz copy) | sequence length < 62 calls | balanced accuracy 0.72 (AUC 0.64) |
| ADFA-LD (npz copy) | sequence length < 187 calls | balanced accuracy 0.51 (AUC 0.52) |

## DongTing details
- 4,793 of the 12,116 attack sequences begin with `execve|brk|access|access|open|fstat`. They are
  98-100% of the sequences from kernels 4.13-4.20. No normal sequence begins that way: normal
  sequences begin with `execve|brk|arch_prctl|access|openat|newfstatat` (6,614 of 6,850). The
  difference is the process start-up of an older user-space, i.e. the recording environment, and it
  is visible before the bug-triggering program runs.
- Raw attack lengths are bimodal (quartiles 31 / 45 / 8,301; maximum 100,000,000), so length alone is
  a weak rule on raw data. In the model-ready copies (lengths 8-4,495) attack sequences are short
  (median 33 against 61 for normal) and the length rule is much stronger; how the encoding
  shortened them was not investigated.

## Limits
- ADFA-LD and PLAID were checked only through the encoded copies shipped with DongTing, not from
  their original releases.
- No model was trained on these datasets here; these are shortcut baselines only.
- LID-DS (attack embedded in normal activity, exploit time recorded) has not been checked yet.

Files: audit_other.py (+ audit_output.txt, audit_other_datasets.json) for the npz copies;
raw_lengths.py (+ raw_lengths.tsv, dongting_raw_length.json, dongting_prefix_rule.json) for raw DongTing.
