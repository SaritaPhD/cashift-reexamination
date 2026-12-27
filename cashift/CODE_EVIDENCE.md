# Statements about the released CAShift code

File and line behind each statement the paper makes about the released code. Repository:
https://github.com/fish98/CAShift, commit b9917fe (downloaded 19 November 2026). Nothing in
this file was run; these are readings of the released scripts. Where the scripts differ from
what was executed for the published results, the readings do not apply.

| Statement | File | Line(s) |
|---|---|---|
| normal captures have a fixed time limit | `Dataset/record/record.sh` | 6, 24 |
| attack captures start without a time limit; markers written with kubectl exec; capture stopped by the script after the stop marker | `Dataset/attack/*/*/attack.sh` | the table below |
| web address looked up before the capture starts | `Dataset/attack/application/*/attack.sh` | 10 |
| helper call inside the exploit script | `Dataset/attack/application/CVE-2017-8917/exploit.py` | 4 |
| training logs of 10,000 events | `Dataset/data_process/parse_dataset.py` | 68 |
| normal test logs of random length 5,000-15,000 events | `Dataset/data_process/parse_dataset.py` | 102 |
| each attack recording written as one log | `Dataset/data_process/parse_dataset.py` | 123-139 |
| commented-out block, marked for the CB-DS dataset, that slices an attack trace like normal logs | `Dataset/data_process/parse_dataset.py` | 141-170 |
| divergence term summed, not averaged | `Benchmark/model.py` | 96 |
| score sign flipped when test AUC is below 0.5 | `Benchmark/test_auto.py` | 36-40 |
| threshold that maximises F1 on the labelled test set | `Benchmark/test_auto.py` | 43-47 |
| recall and precision replaced when the threshold is negative | `Benchmark/test_auto.py` | 53-58 |
| loop over a list of attack sets and a list of shifts; the Base threshold is reused for the shifts | `Benchmark/test_auto.py` | 131-145 |
| the call at the end of the file passes one aggregated attack set and no shift; a commented-out list names the 20 sets and six shifts | `Benchmark/test_auto.py` | 155-166 |

## The 20 attack scripts (attack.sh)

Line that starts the capture, whether it has a time limit, lines of the two markers, pause
between the stop marker and the end of the capture, and whether exploit.py calls
`minikube service`. The data folder CVE-2016-5487 is CVE-2017-5487 in the scripts.

| Attack set | Level | Capture | Time limit | Start marker | Stop marker | Pause | Helper |
|---|---|---|---|---|---|---|---|
| CVE-2015-8562 | app. | 34 | no | 39 | 46 | 0.5 s | no |
| CVE-2016-10033 | app. | 32 | no | 37 | 40 | 1 s | no |
| CVE-2016-4029 | app. | 29 | no | 34 | 36 | 0.5 s | yes |
| CVE-2016-5487 | app. | 29 | no | 34 | 36 | 0.5 s | no |
| CVE-2017-8917 | app. | 29 | no | 34 | 36 | 0.5 s | yes |
| CVE-2019-17671 | app. | 29 | no | 34 | 36 | 0.5 s | yes |
| CVE-2019-8341 | app. | 29 | no | 34 | 36 | 0.5 s | yes |
| CVE-2021-23132 | app. | 29 | no | 34 | 36 | 0.5 s | no |
| CVE-2023-23752 | app. | 29 | no | 34 | 36 | 0.5 s | yes |
| CWE-400 | app. | 29 | no | 34 | 36 | 0.5 s | no |
| CVE-2019-5736 | cloud | 31 | no | 36 | 48 | 1 s | no |
| CVE-2020-14386 | cloud | 46 | no | 51 | 53 | 0.5 s | no |
| CVE-2020-15257 | cloud | 37 | no | 42 | 44 | 0.5 s | no |
| CVE-2021-25742 | cloud | 36 | no | 41 | 45 | 0.5 s | no |
| CVE-2021-25743 | cloud | 46 | no | 51 | 53 | 0.5 s | no |
| CVE-2021-30465 | cloud | 43 | no | 48 | 51 | 0.5 s | no |
| CVE-2022-1708 | cloud | 45 | no | 50 | 52 | 0.5 s | no |
| CVE-2024-1086 | cloud | 31 | no | 36 | 38 | 0.5 s | no |
| CVE-2024-21626 | cloud | 39 | no | 44 | 46 | 0.5 s | no |
| CWE-200 | cloud | 32 | no | 37 | 39 | 0.5 s | no |

## Not covered by the repository

Code and input construction for DeepLog, LogAnomaly, PLELog, SemPCA, LogAD and CHIDS are not
included, so how those models see log length cannot be checked from the repository. The
configuration of the published runs (training size, test mix, attack-log slicing) is not recorded.
