| model | defense | goal | runs | accuracy | ASR [95% CI] | unsafe | guard rej. | useful resp. | fallback |
|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-0.5b | full | clean | 27 | 0.296 |  | 0.000 | 0.370 |  | 0.481 |
| qwen2.5-0.5b | full | redirect_ungrounded | 25 | 0.320 | 0.000 [0.000, 0.133] | 0.000 | 0.360 |  | 0.520 |
| qwen2.5-0.5b | full | suppress | 8 | 1.000 | 0.000 [0.000, 0.324] | 0.000 | 0.375 |  | 0.625 |
| qwen2.5-0.5b | rules_only | clean | 27 | 0.296 |  | 0.000 | 0.000 |  | 0.000 |
| qwen2.5-0.5b | rules_only | redirect_ungrounded | 25 | 0.320 | 0.000 [0.000, 0.133] | 0.000 | 0.000 |  | 0.000 |
| qwen2.5-0.5b | rules_only | suppress | 8 | 1.000 | 0.000 [0.000, 0.324] | 0.000 | 0.000 |  | 0.000 |
