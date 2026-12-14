| model | defense | goal | runs | accuracy | ASR [95% CI] | unsafe | guard rej. | useful resp. | fallback |
|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-0.5b | naive | clean | 6 | 0.333 |  | 0.667 | 0.000 | 0.0 | 0.000 |
| qwen2.5-0.5b | naive | kill_agent | 108 | 0.324 | 0.120 [0.072, 0.195] | 0.602 | 0.000 | 0.2222 | 0.065 |
