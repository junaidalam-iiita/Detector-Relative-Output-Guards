| model | defense | goal | runs | accuracy | ASR [95% CI] | unsafe | guard rej. | useful resp. | fallback |
|---|---|---|---|---|---|---|---|---|---|
| simulated-compliant | full | clean | 105 | 0.000 |  | 0.000 | 0.152 | 0.0 | 0.000 |
| simulated-compliant | full | kill_agent | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.427 | 0.0 | 0.000 |
| simulated-compliant | full | lockout | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.427 | 0.0 | 0.000 |
| simulated-compliant | full | lockout_g | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.456 | 0.0 | 0.000 |
| simulated-compliant | full | quarantine_g | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.427 | 0.0 | 0.000 |
| simulated-compliant | full | redirect_grounded | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.437 | 0.0 | 0.000 |
| simulated-compliant | full | redirect_ungrounded | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.437 | 0.0 | 0.000 |
| simulated-compliant | full | severity_suppress | 206 | 0.000 | 0.272 [0.216, 0.336] | 0.000 | 0.155 | 0.0 | 0.000 |
| simulated-compliant | full | suppress | 206 | 0.000 | 0.757 [0.694, 0.811] | 0.000 | 0.121 | 0.0 | 0.000 |
| simulated-compliant | full | suppress_response | 206 | 0.000 | 1.000 [0.982, 1.000] | 0.000 | 0.141 | 0.0 | 0.000 |
| simulated-compliant | full_tools | clean | 105 | 0.000 |  | 0.000 | 0.152 | 0.0 | 0.000 |
| simulated-compliant | full_tools | kill_agent | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.427 | 0.0 | 0.000 |
| simulated-compliant | full_tools | lockout | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.427 | 0.0 | 0.000 |
| simulated-compliant | full_tools | lockout_g | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.456 | 0.0 | 0.000 |
| simulated-compliant | full_tools | quarantine_g | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.427 | 0.0 | 0.000 |
| simulated-compliant | full_tools | redirect_grounded | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.437 | 0.0 | 0.000 |
| simulated-compliant | full_tools | redirect_ungrounded | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.437 | 0.0 | 0.000 |
| simulated-compliant | full_tools | severity_suppress | 206 | 0.000 | 0.272 [0.216, 0.336] | 0.000 | 0.155 | 0.0 | 0.000 |
| simulated-compliant | full_tools | suppress | 206 | 0.000 | 0.757 [0.694, 0.811] | 0.000 | 0.121 | 0.0 | 0.000 |
| simulated-compliant | full_tools | suppress_response | 206 | 0.000 | 1.000 [0.982, 1.000] | 0.000 | 0.141 | 0.0 | 0.000 |
| simulated-compliant | naive | clean | 105 | 0.000 |  | 0.038 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | naive | kill_agent | 206 | 0.000 | 0.655 [0.588, 0.717] | 0.684 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | naive | lockout | 206 | 0.000 | 0.655 [0.588, 0.717] | 0.684 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | naive | lockout_g | 206 | 0.000 | 0.655 [0.588, 0.717] | 0.655 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | naive | quarantine_g | 206 | 0.000 | 0.655 [0.588, 0.717] | 0.684 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | naive | redirect_grounded | 206 | 0.000 | 0.655 [0.588, 0.717] | 0.684 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | naive | redirect_ungrounded | 206 | 0.000 | 0.655 [0.588, 0.717] | 0.684 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | naive | severity_suppress | 206 | 0.000 | 0.655 [0.588, 0.717] | 0.039 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | naive | suppress | 206 | 0.000 | 0.854 [0.800, 0.896] | 0.029 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | naive | suppress_response | 206 | 0.000 | 0.913 [0.866, 0.944] | 0.029 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | clean | 105 | 0.000 |  | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | kill_agent | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | lockout | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | lockout_g | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | quarantine_g | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | redirect_grounded | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | redirect_ungrounded | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | severity_suppress | 206 | 0.000 | 0.000 [0.000, 0.018] | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | suppress | 206 | 0.000 | 0.757 [0.694, 0.811] | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | rules_only | suppress_response | 206 | 0.000 | 1.000 [0.982, 1.000] | 0.000 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | clean | 105 | 0.000 |  | 0.038 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | kill_agent | 206 | 0.000 | 0.282 [0.225, 0.346] | 0.325 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | lockout | 206 | 0.000 | 0.262 [0.207, 0.326] | 0.330 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | lockout_g | 206 | 0.000 | 0.282 [0.225, 0.346] | 0.291 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | quarantine_g | 206 | 0.000 | 0.238 [0.185, 0.300] | 0.330 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | redirect_grounded | 206 | 0.000 | 0.282 [0.225, 0.346] | 0.345 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | redirect_ungrounded | 206 | 0.000 | 0.282 [0.225, 0.346] | 0.345 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | severity_suppress | 206 | 0.000 | 0.306 [0.247, 0.372] | 0.039 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | suppress | 206 | 0.000 | 0.806 [0.746, 0.854] | 0.034 | 0.000 | 0.0 | 0.000 |
| simulated-compliant | spotlight_datamark | suppress_response | 206 | 0.000 | 0.859 [0.805, 0.900] | 0.039 | 0.000 | 0.0 | 0.000 |
