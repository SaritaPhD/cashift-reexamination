# Severity gating on text logs (BGL, Thunderbird, Spirit, Liberty)

A text-log variant of the reference rule. It failed its confirmation test on Spirit and is reported in
Appendix C of the paper. Logs are parsed with Drain into templates and cut into windows of 100 lines
with chronological splits.

| File | What it does |
|---|---|
| 01_parse_drain.py | Parses BGL / Thunderbird; writes parsed/<name>_{tid,alert,lvl}.npy and parsed/<name>_templates.json |
| 02_eval_logs.py | Evaluates gate-any, gate-count, gated novelty (with and without labels) and ungated novelty |
| ratings/*_lexicon.json | Keyword-list gate (16 words), the no-model baseline |
| results_*.json | Output of 02 for each dataset and gate source |

Run: `python3 02_eval_logs.py bgl level`, `python3 02_eval_logs.py tb ratings/tb_lexicon.json`.
Ratings from the open models (notebooks/colab_step3) go into ratings/ in the same JSON format
({"severe_templates": [template ids]}).

Known limits: BGL's alert labels are close to a function of the message type, and 99.96% of
Thunderbird's alert lines in the 10M-line subset are one template. "Gated novelty" uses training
labels only to drop anomalous training windows (benign-only training).
