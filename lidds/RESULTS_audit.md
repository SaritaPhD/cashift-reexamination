# LID-DS-2021, all 15 scenarios: the recording-length audit (25 Nov 2026)

Length = time from the first to the last recorded system call of a recording. Rule: one threshold on length (or on the number of recorded events). Numbers from results/audit_length.json and features/*.json.

| Scenario | Normal test recordings: shortest (s) | Attack recordings: longest (s) | Attack recordings: median (s) | Length rule: best balanced accuracy | Event-count rule: best balanced accuracy |
|---|---|---|---|---|---|
| Bruteforce_CWE-307 | 40.0 | 29.4 | 20.3 | 1.000 | 0.605 |
| CVE-2012-2122 | 44.0 | 5036.1 | 26.2 | 0.833 | 1.000 |
| CVE-2014-0160 | 42.0 | 30.0 | 20.0 | 1.000 | 0.756 |
| CVE-2017-12635_6 | 42.6 | 38.2 | 27.8 | 1.000 | 0.996 |
| CVE-2017-7529 | 1.8 | 24.7 | 12.1 | 0.841 | 0.933 |
| CVE-2018-3760 | 42.3 | 28.8 | 19.2 | 1.000 | 0.812 |
| CVE-2019-5418 | 44.0 | 29.4 | 20.9 | 1.000 | 0.885 |
| CVE-2020-13942 | 44.3 | 30.3 | 20.1 | 1.000 | 0.904 |
| CVE-2020-23839 | 43.0 | 44.7 | 43.5 | 0.862 | 0.752 |
| CVE-2020-9484 | 43.4 | 36.5 | 26.3 | 1.000 | 0.740 |
| CWE-89-SQL-injection | 43.4 | 43.5 | 34.5 | 0.999 | 0.628 |
| EPS_CWE-434 | 41.6 | 29.4 | 20.9 | 1.000 | 0.980 |
| Juice-Shop | 38.1 | 258.5 | 22.9 | 0.958 | 0.784 |
| PHP_CWE-434 | 44.1 | 29.2 | 19.9 | 1.000 | 0.870 |
| ZipSlip | 40.7 | 29.8 | 19.2 | 1.000 | 0.672 |

A length threshold alone separates attack from normal test recordings with balanced accuracy of at least 0.995 in 11 of 15 scenarios; length or event count does so in 12 of 15. The lowest value of the better rule over all scenarios is 0.862.

The threshold here is the best one on the test recordings, so these figures are an upper bound for a rule fitted on other data; where the two classes do not overlap at all (shortest normal longer than longest attack) the bound is exact.

Scope: this affects any evaluation that classifies whole recordings. It does not affect the timestamp-based scoring of the LID-DS reports (alarm at or after the exploit time), which is the scoring used in RESULTS_frozen_test.md.
