# Re-examining the CAShift benchmark

Replication package for the paper "When Recording Length Is the Label: Re-examining the CAShift
Benchmark for Cloud Attack Detection".

Sarita Nandal, Indian Institute of Technology Roorkee (sarita@ma.iitr.ac.in)

## Scope

The study examines the released code (commit b9917fe) and data of CAShift (FSE 2025), a
system-call benchmark for cloud attack detection. Main results:

- Attack and normal recordings differ in length. A rule on length alone misses 1 of 2,000
  attack recordings and flags 0 of 9,411 normal ones.
- The released VAE scores a log by something that grows with its length. The summed term alone
  separates the classes (AUC 1.00). With every log cut to the same length, slices that end before
  the attack starts are still separated from Base normal logs (AUC 0.72, full training set).
- Trained on all 1,067 Base training recordings, the released VAE shows the direction of the
  published fall under the two runtime shifts (F1 0.79 and 0.76; published 0.67 and 0.69). In these runs the
  fall is false alarms on the shifted normal logs (64% and 80% flagged at a label-free threshold,
  in every one of the eight test recordings at least 55% and 68%). With 60 training recordings it
  does not appear.
- The released evaluation function flips the score when the test AUC is below 0.5 and, whenever
  its threshold is negative, replaces recall and precision by a formula (test_auto.py, lines
  36-40 and 53-58). The result is not a valid metric: `cashift/69_metric_fixture.py` shows cases
  where it is -9, 2 or undefined, using the original function and no data. When nearly every log is
  above the threshold the replaced metric comes out near 0.666, whatever the data. The AE runs land
  there under the two runtime shifts in all 18 runs (0.67; 0.11 without the replacement), and 5 of the 16
  published values for those shifts are within 0.02 of 2/3. With a threshold set from validation
  data alone the AE flags 5-9% of the attack logs. How the published numbers were produced is not known; the
  result describes the released function only.
- The attack recordings differ from the Base normal set before the attack starts (AUC at least
  0.99 on the two seconds before the start marker). The two groups were captured differently:
  the same system call is stored as a different event type.
- The start marker is a `kubectl exec` and leaves a trace for about half a second, so the 0.5 s
  after it are left out. Each recording is then scored against its own pre-attack part with two
  detectors, a PCA on event frequencies and STIDE. They agree on the cloud-level sets (mostly
  detectable) and on the 3 application-level sets with neither a logged request nor a helper call
  (at most 0.60 and 0.62). On the rest they disagree.
- For the PCA detector, the detectable application-level sets are exactly the 5 whose exploit
  script calls `minikube service` again after the marker (an SSH session on the node). STIDE does
  not show this split, so it is an association for one detector, not a cause.
- In the 3 remote-code-execution sets the commands the exploit is supposed to run start in
  none of the 300 recordings.
- LID-DS 2021 has a length proxy if whole recordings are classified (8 of 15 scenarios with a
  threshold from training data). Its own scoring uses exploit times and is not affected.

A small rule ("gated novelty") serves as a reference point. Its test was written down before it
was run on LID-DS 2021: 0 false alarms, 594 of 1,815 attacks found. STIDE finds
1,577 with alarms in 136 of 11,341 normal recordings, so STIDE is the stronger detector there.
A text-log version of the idea failed its own test on Spirit; it is in text_logs/.

## Layout

    cashift/      everything on CAShift. results/ has the raw result files
    lidds/        LID-DS 2021, all 15 scenarios, the protocol file written before the test, STIDE
    text_logs/    BGL / Thunderbird / Spirit / Liberty (the idea that did not hold up)
    notebooks/    the Colab notebooks for the GPU parts
    paper/        make_numbers.py and make_figures.py - every number, table and figure in the
                  paper is written by these two from the result files. make_numbers.py also
                  reads the CAShift code archive (CAShift-master.zip in the top folder);
                  make_figures.py needs the feature files written by cashift/07
    AUDIT_CHECKLIST.md
    DATA_MANIFEST.md   sizes, MD5 and recording counts of the dataset archives that were analysed

Scripts in cashift/ are numbered in the order of the analyses. Scripts 40-45 are exploratory and
are not used in the paper. The paper rests on:

    30  length rule, whole-recording PCA
    5x  reference rule, sequence models on windows, SemPCA
    61  evaluation A next to the published table, error-rate score, random-slice overlap
    62  within-recording evaluation with recordings as units, marker control, background of
        the recordings, comparison with App2 normals, helper threads removed
    63  one pass over the raw attack recordings (helper threads, request lines, programs started)
    64  summary of 63
    65  STIDE inside the recordings, same windows and margin as 62
    66  the released evaluation function, re-implemented line by line, on the saved AE/VAE scores
    67  data manifest
    68  summary of the GPU run with the full training set (notebooks/colab_step9); one row per run
        and condition with confusion counts in results/step9_metrics_by_run.csv
    69  test cases for the released evaluation function (no data needed; with scikit-learn and
        the path of CAShift-master.zip it also runs the original function)
    70  the inputs of the model tests, one row per test log, and intervals from resampled recordings

CODE_EVIDENCE.md gives file and line in the CAShift repository for every statement the paper
makes about the released code.

## Data

No dataset is redistributed. All data are public and are obtained from their original sources:

- CAShift: https://github.com/fish98/CAShift (dataset link is in their README)
- LID-DS 2021: link on the LID-DS project page
- DongTing: https://zenodo.org/records/6627050
- BGL, Thunderbird: LogHub. Liberty and Spirit: https://www.usenix.org/cfdr-data
- GloVe 6B 300d: https://zenodo.org/records/4925376

DATA_MANIFEST.md lists size, MD5 and recording counts of the archives as downloaded, so that a
later download can be compared with them.
A few result files quote short strings from the recordings (program names, log lines) as evidence.

## Running it

Plain Python 3 and numpy, nothing else, except the notebooks (PyTorch, transformers, T4 GPU).
The notebooks read the folders `colab_data`, `colab_data_extra` and (step 9) `colab_data_full`
from Google Drive; cashift/06, 08 and 09 write them from the extracted features.
Paths to the datasets are set at the top of each script.
The Sysdig capture files are read directly in Python. The reader was checked against Sysdig
0.41.4 on 14 traces (3,398,745 lines, all matched; `notebooks/colab_step9/reader_check.py`)
and earlier on three others (`validate_reader_with_sysdig.py`).

For CAShift the order is 01 (index the zip) -> 07 (extract features) -> 30 -> 5x -> 61 -> 63, 64
-> 62 -> 65 -> 66. Feature extraction takes a few hours in pure Python; 62 to 66 take minutes.
STIDE on all of LID-DS 2021 (`lidds/run_stide.sh`, resumable; repeat until it reports 15 of 15)
takes about 40 minutes on four cores.

## Limitations

- The AE and VAE were trained on 60, 165, 400 and all 1,067 Base training recordings, with five
  seeds each and three for the full set (the GPU budget ended before the last two).
  Tests use 10-20 attack recordings per set and eight recordings per normal condition.
- The AE reaches a lower F1 on Base than the CAShift paper reports (0.871 with the full training
  set, against 0.94). The reason is not known.
- Scored per attack set, as the released code does, the metric replacement gives undefined values
  or values outside 0 to 1 in most cases under the runtime shifts, so the paper reports the pooled
  evaluation.
- DeepLog and LogAnomaly use the logdeep model classes; the SemPCA detector and STIDE were
  implemented from the papers. CHIDS, PLELog and LogAD were not run.
- The helper result is an association. Removing the helper's own threads changes nothing
  because their events end before the 0.5 s margin; only new recordings without the call would
  settle it.
- "No trace" means no request line in a web-server log and no program started by the exploit.
  It does not prove that an exploit failed.
- The list of the reference rule came from a language model (Qwen2.5-7B-Instruct). Prompts and
  answers are in text_logs/ratings/step3 (the system-call names were rated in the same run as
  the text logs); the list itself is lidds/frozen_gate.json.
- The two FROZEN_PROTOCOL files are kept exactly as they were written before the tests.

The code of this package is under the MIT licence. The AE and VAE classes are taken from the
CAShift repository and the LSTM models from logdeep, both MIT.
