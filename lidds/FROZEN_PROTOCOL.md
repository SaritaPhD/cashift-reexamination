# Frozen protocol for the confirmation test on LID-DS-2021
Written 2026-11-23 05:08 UTC, after inspecting the file format on one training recording and the metadata of one
attack recording, and BEFORE reading any test recording's system calls.

Scenarios (all that were downloaded): CVE-2014-0160, CVE-2018-3760, CVE-2020-23839, PHP_CWE-434.

Method (unchanged from CAShift, Table 7 / 54_model_rated_gates.py)
- Gate: the 20 event names in frozen_gate.json (Qwen2.5-7B-Instruct, majority of three wordings).
  Names in LID-DS that the model never rated are treated as not gated.
- Only ENTER events ('>') are used.
- Detector "gated novelty": an alarm is raised at the first enter event whose name is on the gate
  and never occurs in the scenario's training recordings. No threshold, no tuning, validation
  recordings are not used for fitting.
- Control "novelty (no gate)": same with any name unseen in training.

Scoring (per recording, as in the LID-DS dataset reports)
- An attack recording counts as detected if an alarm is raised at or after the first exploit
  timestamp in its metadata. An alarm before that timestamp is a false alarm.
- A normal test recording with any alarm is a false alarm.
- Reported: detection rate, false-alarm rate over normal test recordings, pre-exploit false alarms,
  precision / recall / F1 over test recordings, for each scenario separately.

Expectations written down in advance
- CVE-2014-0160 (Heartbleed, memory read) and CVE-2018-3760 (path traversal file read): the attack
  needs no process, privilege or namespace call, so the gate is expected to MISS them.
- CVE-2020-23839 (reverse shell) and PHP_CWE-434 (uploaded web shell): expected to be DETECTED if
  the normal workload does not itself start programs.
A miss on the first two is not a failure of the test; false alarms on normal recordings, or a miss
on the last two, are.

## Addendum written 2026-11-24 17:31 UTC: the remaining 11 scenarios
Written after checking only that the 11 zip files open and how many recordings each split holds,
and BEFORE extracting any of them. Method, gate, scoring: unchanged (see above).

Expectations, from the public description of each scenario (not from its data):
- Expected DETECTED (the exploit makes the server start a program): CVE-2017-12635_6,
  CVE-2020-9484, CVE-2020-13942, EPS_CWE-434.
- Expected MISSED (the exploit reads, guesses or writes data without starting a program):
  Bruteforce_CWE-307, CVE-2012-2122, CVE-2017-7529, CVE-2019-5418, CWE-89-SQL-injection,
  Juice-Shop, ZipSlip.
- Known way an expected detection can fail: if the normal workload of a scenario itself starts
  programs, execve is already in training and raises no alarm. That would be reported as a miss.
The claim under test is the same as before: no false alarms on normal recordings in any scenario,
and detection where a new program is started. All 15 scenarios are reported whatever the outcome.
