# Open-model gates: results of the colab_step3 run (23 Nov 2026)

All numbers below are written by this script from results_open_model_gates.json, results_gate_selection.json and cashift_study/results/model_rated_gates.json. Detector: gated novelty. F1 on the test period.

## 1. Rule fixed before the run (Qwen2.5-7B-Instruct, majority of three wordings)

| Data | 80/20 test | paper-1 test |
|---|---|---|
| bgl | 0.733 | 0.598 |
| tb | 0.760 | 0.606 |
| CAShift normal windows flagged, seven conditions | 0.000 0.000 0.000 0.000 0.000 0.000 0.000 | (hand list: 0.000 0.000 0.000 0.000 0.000 0.000 0.007) |

The fixed rule holds on system calls and fails on the two text logs.

## 2. Wording 3 alone ("the message itself states that a component has failed ..."), each model

| Data | Model | 80/20 test | paper-1 test |
|---|---|---|---|
| bgl | Qwen2.5-7B-Instruct | 0.904 | 0.702 |
| bgl | Phi-3.5-mini-instruct | 0.879 | 0.883 |
| bgl | Qwen2.5-3B-Instruct | 0.902 | 0.910 |
| tb | Qwen2.5-7B-Instruct | 0.943 | 0.910 |
| tb | Phi-3.5-mini-instruct | 0.955 | 0.922 |
| tb | Qwen2.5-3B-Instruct | 0.960 | 0.931 |

Wording 3 was NOT chosen in advance. These are development results until confirmed on data not yet used.

## 3. Gate chosen on a labelled validation slice before the test period (04_select_gate.py)

| Data | Split | Chosen gate | Validation F1 | Test F1 |
|---|---|---|---|---|
| bgl | paper-1 60/10/30 | Qwen2.5-3B-Instruct_prompt3 | 0.898 | 0.910 |
| bgl | standard 80/20 | Phi-3.5-mini-instruct_majority | 0.931 | 0.878 |
| tb | paper-1 60/10/30 | Qwen2.5-3B-Instruct_majority | 0.996 | 0.931 |
| tb | standard 80/20 | Phi-3.5-mini-instruct_majority | 0.182 | 0.773 |

Thunderbird, standard split: the validation slice holds one anomalous window, so the choice there is not meaningful.

Reference, BGL with its own level field as the gate: 0.955 (80/20), 0.975 (paper-1).

## 4. Notes

- No model reproduces BGL's level field (kappa between -0.13 and 0.08 at template level), yet strict gates still work: the gate only has to admit the alert message types and keep out new benign ones.
- Qwen2.5-3B-Instruct answers No to everything under wording 2. Wording 1 admits 1.7 to 3 times as many templates as wording 3 for every model (for example 198 against 114 on BGL and 420 against 200 on Thunderbird with Qwen2.5-7B-Instruct).
- System-call gates vary from 0 to 175 names across model and wording; the two loosest flag up to 99% of normal windows in the gVisor / cri-o conditions.
