# Confirmation test on Spirit and Liberty: result (23 Nov 2026)

Protocol: FROZEN_PROTOCOL_logs.md. Numbers written by this script from results_confirmation_spirit_liberty.json.

## Spirit (first 10M lines), gated novelty, F1 on the test period

| Gate | Severe templates | 80/20 test: F1 (P / R) | paper-1 test: F1 (P / R) |
|---|---|---|---|
| FROZEN: wording 3, 2 of 3 models | 75 | 0.028 (1.000 / 0.014) | 0.023 (0.889 / 0.012) |
| no gate (unseen-template rule) | 1347 | 0.923 (0.885 / 0.965) | 0.519 (0.354 / 0.969) |
| keyword list | 213 | 0.939 (0.972 / 0.908) | 0.531 (0.373 / 0.925) |
| wording 3, Qwen2.5-7B-Instruct alone | 148 | 0.221 (0.946 / 0.125) | 0.164 (0.733 / 0.093) |
| wording 3, Phi-3.5-mini-instruct alone | 74 | 0.028 (0.857 / 0.014) | 0.023 (0.800 / 0.012) |
| wording 3, Qwen2.5-3B-Instruct alone | 58 | 0.023 (1.000 / 0.012) | 0.020 (0.636 / 0.010) |
| wording 1, 2 of 3 models | 318 | 0.966 (0.967 / 0.965) | 0.545 (0.379 / 0.969) |
| wording 2, 2 of 3 models | 61 | 0.294 (1.000 / 0.172) | 0.218 (1.000 / 0.122) |

**Outcome: FAILED.** The frozen rule finds about 1% of the anomalous windows; it is far below both the rule without a gate and the keyword list, which was the failing condition written in advance.

Why: the message types that carry Spirit's alerts in the test period ("task_check, cannot tm_reply ...", "im_eof, Premature end of message ...", "cciss: cmd ... has CHECK CONDITION", "authentication failure ...") are rated not severe under the strict wording by two or all three models. The loose wording 1 rates them severe, but then admits so many templates that it behaves like no gate. The wording that worked on BGL and Thunderbird is the one that fails here.

## Liberty (first 40M lines), false alarms on benign test windows (supplementary)

| Gate | 80/20 test | paper-1 test |
|---|---|---|
| FROZEN: wording 3, 2 of 3 models | 0 of 79998 | 0 of 119997 |
| no gate (unseen-template rule) | 27 of 79998 | 28 of 119997 |
| keyword list | 1 of 79998 | 1 of 119997 |
| wording 3, Qwen2.5-7B-Instruct alone | 11 of 79998 | 11 of 119997 |
| wording 3, Phi-3.5-mini-instruct alone | 0 of 79998 | 0 of 119997 |
| wording 3, Qwen2.5-3B-Instruct alone | 1 of 79998 | 1 of 119997 |
| wording 1, 2 of 3 models | 11 of 79998 | 11 of 119997 |
| wording 2, 2 of 3 models | 1 of 79998 | 1 of 119997 |

Conclusion for the paper: a language-model severity rating is not a reliable gate for text logs. The BGL result with the log's own level field stands (0.955 / 0.975) but is specific to BGL. The development numbers in RESULTS_open_model_gates.md must not be quoted as results.
