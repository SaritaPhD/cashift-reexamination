# Audit checklist

The seven questions of Section 5.2 of the paper, with the script that answers each one here.
Questions 1-5 can be answered from a dataset and its collection scripts before any model is
trained; 6 and 7 need the evaluation code or a trained model. Each question has three possible
answers: no problem found, problem found, or unknown for lack of evidence.

1. **Length.** Does recording length, or event count, separate attack from normal recordings?
   (`cashift/30_analysis_v2.py`, `lidds/03_audit.py`)
2. **Units.** Are attack and normal inputs cut the same way before a model sees them?
   (`cashift/CODE_EVIDENCE.md`)
3. **Context.** Does a detector given only data from before the attack separate the classes,
   and were all classes captured with one configuration? (`cashift/62_recording_level.py`, part B)
4. **Harness.** Do collection commands (markers, helper calls, file copies) run inside the
   labelled interval, and is the margin around them checked?
   (`cashift/62_recording_level.py`, part A1; `cashift/63_raw_pass.py`)
5. **Outcome.** Did the exploit have its effect, and does it leave any trace in the recorded
   channel? (`cashift/63_raw_pass.py`, `cashift/64_exploit_traces.py`)
6. **Threshold and metric.** Are the decision threshold and the direction of the score chosen
   without test labels, and is the metric computed as defined? (`cashift/66_released_metrics.py`, `cashift/68_step9_summary.py`)
7. **Score.** Does the detector's score track a nuisance variable such as length?
   (`notebooks/colab_step2`, `colab_step8`, `colab_step9`)

For the released CAShift code and data the study finds a problem under questions 1-4, 6 and 7 (question 7
for the released VAE). For question 5 the answer is "problem found" for the three sets whose
payload commands never start and "unknown" for the others. For LID-DS 2021 it finds a problem
under question 1 only if whole recordings are classified. The checklist comes from this one case
and has not been validated on other benchmarks.
