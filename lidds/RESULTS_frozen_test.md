# LID-DS-2021, all 15 scenarios: result of the frozen test (25 Nov 2026)

Protocol and expectations: FROZEN_PROTOCOL.md (first four scenarios 23 Nov, addendum for the other eleven 24 Nov, both written before extraction). Gate: frozen_gate.json. Numbers written by this script from results/frozen_test.json.

| Scenario | Expected | Attack recordings detected | False alarms: normal recordings / before the exploit | F1 | As expected? | No gate: detected | No gate: false alarms | No gate F1 |
|---|---|---|---|---|---|---|---|---|
| Bruteforce_CWE-307 | missed | 0 of 139 | 0 of 768 / 0 | 0.000 | yes | 0 of 139 | 0 | 0.000 |
| CVE-2012-2122 | missed | 0 of 120 | 0 of 762 / 0 | 0.000 | yes | 120 of 120 | 0 | 1.000 |
| CVE-2014-0160 | missed | 0 of 120 | 0 of 758 / 0 | 0.000 | yes | 0 of 120 | 0 | 0.000 |
| CVE-2017-12635_6 | detected | 119 of 119 | 0 of 753 / 0 | 1.000 | yes | 119 of 119 | 0 | 1.000 |
| CVE-2017-7529 | missed | 0 of 119 | 0 of 729 / 0 | 0.000 | yes | 0 of 119 | 0 | 0.000 |
| CVE-2018-3760 | missed | 0 of 122 | 0 of 737 / 0 | 0.000 | yes | 122 of 122 | 0 | 1.000 |
| CVE-2019-5418 | missed | 0 of 120 | 0 of 760 / 0 | 0.000 | yes | 0 of 120 | 2 | 0.000 |
| CVE-2020-13942 | detected | 117 of 118 | 0 of 756 / 0 | 0.996 | yes | 118 of 118 | 0 | 1.000 |
| CVE-2020-23839 | detected | 120 of 120 | 0 of 760 / 0 | 1.000 | yes | 120 of 120 | 4 | 0.984 |
| CVE-2020-9484 | detected | 120 of 120 | 0 of 759 / 0 | 1.000 | yes | 120 of 120 | 0 | 1.000 |
| CWE-89-SQL-injection | missed | 0 of 120 | 0 of 760 / 0 | 0.000 | yes | 120 of 120 | 0 | 1.000 |
| EPS_CWE-434 | detected | 0 of 121 | 0 of 759 / 0 | 0.000 | NO | 121 of 121 | 0 | 1.000 |
| Juice-Shop | missed | 0 of 121 | 0 of 760 / 0 | 0.000 | yes | 75 of 121 | 1 | 0.761 |
| PHP_CWE-434 | detected | 118 of 118 | 0 of 760 / 0 | 1.000 | yes | 118 of 118 | 2 | 0.992 |
| ZipSlip | missed | 0 of 118 | 0 of 760 / 0 | 0.000 | yes | 0 of 118 | 0 | 0.000 |

Summary. Gated novelty: 0 false alarms in 11341 normal test recordings and 0 alarms before an exploit, over all 15 scenarios. 5 scenarios detected (594 of 595 attack recordings in them), 10 missed. 14 of 15 expectations held.

The one expectation that failed is EPS_CWE-434: its normal workload already starts programs (gated names in training: clone, execve), so execve raises no alarm. This is the failure mode named in the protocol before extraction.

Novelty without the gate detects 9 of 15 scenarios with 9 false alarms in total. On this dataset, which has no environment shift, it covers more attacks than the gate; the gate keeps only the program-starting attacks and has no false alarms. Under environment shift the ungated rule flags 86-100% of normal windows (CAShift, Table 7a).

Not yet done: comparison with the baselines published for LID-DS-2021.
