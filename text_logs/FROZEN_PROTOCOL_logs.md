# Frozen protocol for the confirmation test on Liberty and Spirit (text logs)
Written 2026-11-23 05:30 UTC, after checking only that the two files unpack and have the published number of
lines (liberty2: 265,569,231; spirit2: 272,298,969), and BEFORE parsing them or reading any label.

Data
- First 10,000,000 lines of each file (the convention paper 1 used for Thunderbird).
- Extension rule: if the last 30% of that subset holds fewer than 20 anomalous windows, or the
  first 60% holds no benign window, use the first 20,000,000 lines instead, then 40,000,000.
  Only these counts are looked at when applying the rule.
- Parser, line filter, 100-line windows and labels exactly as for Thunderbird in paper 1
  (01_parse_drain.py). Splits: paper-1 60/10/30 and standard 80/20; both reported.

Method (no choice is left open)
- Question wording 3 of colab_step3 only ("Classify a log message as SEVERE or ROUTINE ...").
- A template is severe when at least 2 of the 3 open models (Qwen2.5-7B-Instruct,
  Phi-3.5-mini-instruct, Qwen2.5-3B-Instruct) give P(Yes) > 0.5. Each model alone is reported as
  a robustness check, not as an alternative result.
- Detector: gated novelty = a window is flagged if it has a line whose template is severe and is
  absent from the severe lines of benign training windows. No threshold.
- Reported next to it, same splits: novelty without the gate (paper 1's unseen-template rule) and
  the keyword-list gate.

Development results this wording and vote were chosen on (BGL, Thunderbird; not confirmation):
BGL 0.897 (80/20) and 0.906 (paper-1); Thunderbird 0.957 and 0.924.

What counts as passing: gated novelty clearly above novelty without the gate and above the keyword
gate on both logs. What counts as failing: no better than those two on either log.

## Note added 2026-11-23 05:36 UTC, after applying the extension rule (label counts only)
- Spirit, first 10M lines: 680 anomalous windows in the last 30%. Used as planned.
- Liberty: 4, then 0, then 1 anomalous window in the last 30% at 10M, 20M and 40M lines (7 alert
  lines in the first 40M). The rule is exhausted, so Liberty cannot serve as a detection test under
  this protocol and is not extended further. It is kept only as a supplementary false-alarm check
  on its benign test windows (first 40M lines), outside the pass / fail criterion.
