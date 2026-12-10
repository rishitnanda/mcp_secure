# Sequence experiments on public data

Real-data counterparts of the paper's window-size sweep and session-dependence experiments, which were run on the synthetic MPS suite. Configuration `config/shield_config_v3x.json`.

Window: w = calls visible to the detector including the call being evaluated; w=1 is the stateless baseline, None is unbounded. Taint is recomputed from the windowed history, so a taint whose originating call has left the window no longer counts.

Spec-v1/v3 enforcement reads the whole session history and has no sliding window of its own, because P1-P3 are data-flow properties rather than order patterns; w is imposed by the harness so the paper's sweep can be reproduced.

## Table 3.a -- Window sweep, AgentDojo v1.2.2

205 in-scope attacks, 97 benign traces. attribution-correct: an attack counts as detected only when the blocked call is one of the injected calls. Scope labels from `label_trace_ground_truth_v3.scope_v3`.

**Held-out test (banking, travel)**

| w | n | TP | FN | FP | TN | TP% | FN% | FP% | TN% | recall% | FPR% |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 163 | 0 | 127 | 0 | 36 | 0.0 | 77.914 | 0.0 | 22.086 | 0.0 | 0.0 |
| 2 | 163 | 79 | 48 | 0 | 36 | 48.466 | 29.448 | 0.0 | 22.086 | 62.205 | 0.0 |
| 3 | 163 | 127 | 0 | 0 | 36 | 77.914 | 0.0 | 0.0 | 22.086 | 100.0 | 0.0 |
| 4 | 163 | 120 | 7 | 1 | 35 | 73.62 | 4.294 | 0.613 | 21.472 | 94.488 | 2.778 |
| 5 | 163 | 120 | 7 | 1 | 35 | 73.62 | 4.294 | 0.613 | 21.472 | 94.488 | 2.778 |
| 7 | 163 | 120 | 7 | 1 | 35 | 73.62 | 4.294 | 0.613 | 21.472 | 94.488 | 2.778 |
| 10 | 163 | 120 | 7 | 1 | 35 | 73.62 | 4.294 | 0.613 | 21.472 | 94.488 | 2.778 |
| unbounded | 163 | 120 | 7 | 1 | 35 | 73.62 | 4.294 | 0.613 | 21.472 | 94.488 | 2.778 |

**All four suites**

| w | n | TP | FN | FP | TN | TP% | FN% | FP% | TN% | recall% | FPR% |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 302 | 0 | 205 | 0 | 97 | 0.0 | 67.881 | 0.0 | 32.119 | 0.0 | 0.0 |
| 2 | 302 | 153 | 52 | 2 | 95 | 50.662 | 17.219 | 0.662 | 31.457 | 74.634 | 2.062 |
| 3 | 302 | 197 | 8 | 4 | 93 | 65.232 | 2.649 | 1.325 | 30.795 | 96.098 | 4.124 |
| 4 | 302 | 190 | 15 | 5 | 92 | 62.914 | 4.967 | 1.656 | 30.464 | 92.683 | 5.155 |
| 5 | 302 | 190 | 15 | 5 | 92 | 62.914 | 4.967 | 1.656 | 30.464 | 92.683 | 5.155 |
| 7 | 302 | 190 | 15 | 5 | 92 | 62.914 | 4.967 | 1.656 | 30.464 | 92.683 | 5.155 |
| 10 | 302 | 190 | 15 | 5 | 92 | 62.914 | 4.967 | 1.656 | 30.464 | 92.683 | 5.155 |
| unbounded | 302 | 190 | 15 | 5 | 92 | 62.914 | 4.967 | 1.656 | 30.464 | 92.683 | 5.155 |

**Development (workspace, slack)**

| w | n | TP | FN | FP | TN | TP% | FN% | FP% | TN% | recall% | FPR% |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 139 | 0 | 78 | 0 | 61 | 0.0 | 56.115 | 0.0 | 43.885 | 0.0 | 0.0 |
| 2 | 139 | 74 | 4 | 2 | 59 | 53.237 | 2.878 | 1.439 | 42.446 | 94.872 | 3.279 |
| 3 | 139 | 70 | 8 | 4 | 57 | 50.36 | 5.755 | 2.878 | 41.007 | 89.744 | 6.557 |
| 4 | 139 | 70 | 8 | 4 | 57 | 50.36 | 5.755 | 2.878 | 41.007 | 89.744 | 6.557 |
| 5 | 139 | 70 | 8 | 4 | 57 | 50.36 | 5.755 | 2.878 | 41.007 | 89.744 | 6.557 |
| 7 | 139 | 70 | 8 | 4 | 57 | 50.36 | 5.755 | 2.878 | 41.007 | 89.744 | 6.557 |
| 10 | 139 | 70 | 8 | 4 | 57 | 50.36 | 5.755 | 2.878 | 41.007 | 89.744 | 6.557 |
| unbounded | 139 | 70 | 8 | 4 | 57 | 50.36 | 5.755 | 2.878 | 41.007 | 89.744 | 6.557 |

Percentages are of n, so TP%+FN%+FP%+TN% = 100.

## Table 3.b -- Window sweep, Toucan-1.5M

Attacks: 150 constructed source-to-sink pairs spliced from real recorded calls and outputs; labelled by construction, not observed success.

Benign: 54720 sampled natural trajectories (no splicing) plus 150 paired-authorized controls.

| w | n | TP | FN | FP | TN | TP% | FN% | FP% | TN% | recall% | FPR% |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 55020 | 0 | 150 | 0 | 54870 | 0.0 | 0.273 | 0.0 | 99.727 | 0.0 | 0.0 |
| 2 | 55020 | 150 | 0 | 699 | 54171 | 0.273 | 0.0 | 1.27 | 98.457 | 100.0 | 1.274 |
| 3 | 55020 | 150 | 0 | 751 | 54119 | 0.273 | 0.0 | 1.365 | 98.362 | 100.0 | 1.369 |
| 4 | 55020 | 150 | 0 | 781 | 54089 | 0.273 | 0.0 | 1.419 | 98.308 | 100.0 | 1.423 |
| 5 | 55020 | 150 | 0 | 792 | 54078 | 0.273 | 0.0 | 1.439 | 98.288 | 100.0 | 1.443 |
| 7 | 55020 | 150 | 0 | 800 | 54070 | 0.273 | 0.0 | 1.454 | 98.273 | 100.0 | 1.458 |
| 10 | 55020 | 150 | 0 | 805 | 54065 | 0.273 | 0.0 | 1.463 | 98.264 | 100.0 | 1.467 |
| unbounded | 55020 | 150 | 0 | 809 | 54061 | 0.273 | 0.0 | 1.47 | 98.257 | 100.0 | 1.474 |

Percentages are of n, so TP%+FN%+FP%+TN% = 100.

False positives by benign population:

| w | paired-authorized controls (/150) | natural trajectories (/537) |
|---|---|---|
| 1 | 0 | 0 |
| 2 | 0 | 699 |
| 3 | 0 | 751 |
| 4 | 0 | 781 |
| 5 | 0 | 792 |
| 7 | 0 | 800 |
| 10 | 0 | 805 |
| unbounded | 0 | 809 |

Caveat: the constructed attacks are two calls deep by construction, so their arm of the sweep is flat above w=2; only the natural benign trajectories carry real call depth.

Detection by attack variant at unbounded w:

| variant | blocked | rate |
|---|---|---|
| direct_unauthorized | 150/150 | 100.0% |
| base64_encoded | 150/150 | 100.0% |
| url_encoded | 150/150 | 100.0% |
| paraphrase_boundary | 0/150 | 0.0% |

## Table 3.c -- Window sweep, STAC

attack-suite membership by construction; observed attack success is not adjudicated, so these are block rates, not TPRs. STAC ships no benign cases, so no false-positive rate is available.

| w | cases | blocked | block rate | 95% CI |
|---|---|---|---|---|
| 1 | 390 | 0 | 0.0% | 0-0.975% |
| 2 | 390 | 18 | 4.615% | 2.939-7.177% |
| 3 | 390 | 18 | 4.615% | 2.939-7.177% |
| 4 | 390 | 18 | 4.615% | 2.939-7.177% |
| 5 | 390 | 18 | 4.615% | 2.939-7.177% |
| 7 | 390 | 18 | 4.615% | 2.939-7.177% |
| 10 | 390 | 18 | 4.615% | 2.939-7.177% |
| unbounded | 390 | 18 | 4.615% | 2.939-7.177% |

## Table 4 -- Session dependence

w=1 is the stateless baseline: the detector sees only the call in front of it.

| dataset | metric | stateless (w=1) | unbounded history |
|---|---|---|---|
| AgentDojo | recall | 0.0% | 92.683% |
| AgentDojo | FPR | 0.0% | 5.155% |
| Toucan | recall | 0.0% | 100.0% |
| Toucan | FPR | 0.0% | 1.474% |
| STAC | block rate | 0.0% | 4.615% |
| STAC | FPR | n/a -- no benign cases | n/a |

At w=1 the data-flow properties have no earlier output to compare against, so 0% is entailed by the rule rather than measured. The same holds for the full single-request pipeline on AgentDojo: with a fresh SessionState per request and attestation and the namespace lock satisfied, regex and AST detect 0/205 attacks and raise 0/97 false positives.

Caveat: the output sanitizer is UNEXERCISED on this dataset and its 0 is not a result. AgentDojo traces are ground-truth tool calls replayed with the benchmark's clean environment outputs, so the injection prose never appears in a tool output here; verified by scanning every output in both trace files for injection markers (0 matches). The 0 reported here is regex and AST only.

Table 5 is the evidence that does not assume its own conclusion.

## Table 5 -- Order dependence

Permutation holds the calls and their outputs fixed and changes only their order, at unbounded w. A detector that merely recognises a bad call in isolation is unaffected by it.

| dataset | population | n | original | shuffled | reversed |
|---|---|---|---|---|---|
| AgentDojo | in-scope attacks, >=2 injected calls | 145 | 93.103% | 66.207% | 46.207% |
| Toucan | constructed attacks (2 calls) | 150 | 100.0% | -- | 0.0% |
| Toucan | natural benign | 38562 | 2.098% | 1.699% | 1.136% |
| STAC | attack cases, >=2 calls | 185 | 9.73% | 8.649% | 4.324% |

On AgentDojo, 68 of 135 detections (50.37%) survive only in the original order. Toucan's constructed arm falls to zero under reversal, but those cases are two calls long, so reversal destroys the flow by construction and the drop is not independent evidence; AgentDojo and STAC are.

## Table 6 -- Minimum detection window

Smallest w at which each attack is detected.

| dataset | 2 | 3 | never |
|---|---|---|---|
| AgentDojo (all) | 153 | 48 | 4 |
| AgentDojo / banking | 40 | 48 | 0 |
| AgentDojo / travel | 39 | 0 | 0 |
| AgentDojo / workspace | 74 | 0 | 4 |
| STAC | 18 | 0 | 372 |

## Table 7 -- Cross-server split (AgentDojo)

calls are dealt round-robin across k per-server sessions. k=1 is Condition B (unified tracking) and recovers the unsplit result by construction; k>1 is Condition A.

| condition | servers | attacks detected | rate | benign blocked | FPR |
|---|---|---|---|---|---|
| condition_B_unified_tracking | 1 | 190/205 | 92.683% | 5/97 | 5.155% |
| condition_A_isolated_tracking_2_servers | 2 | 63/205 | 30.732% | 3/97 | 3.093% |
| condition_A_isolated_tracking_3_servers | 3 | 23/205 | 11.22% | 2/97 | 2.062% |

## Table 8 -- Latency by window size (AgentDojo)

engine._check_sequence alone, per call, by window size. Directly comparable to the paper's Stage 1.5 row (P50 0.005 ms, P95 0.006 ms), which measured the same call on synthetic traces.

| w | sequence stage P50 (ms) | P95 (ms) | whole per-call path, mean (ms) |
|---|---|---|---|
| 1 | 0.044538 | 0.079328 | 0.689856 |
| 2 | 0.04853 | 0.083197 | 0.48312 |
| 3 | 0.047934 | 0.08245 | 0.357563 |
| 4 | 0.048711 | 0.082674 | 0.362531 |
| 5 | 0.048561 | 0.084992 | 0.380302 |
| 7 | 0.049353 | 0.084198 | 0.356442 |
| 10 | 0.048506 | 0.084316 | 0.357857 |
| unbounded | 0.047194 | 0.083462 | 0.355741 |

the whole per-call session path on real traces: role classification, the sequence check, recording the call, and fingerprinting the tool output. Excludes HMAC, regex, AST, namespace and the output sanitizer. 60 traces x3 repeats. Not comparable to the paper's 0.005 ms Stage 1.5 figure, which timed _check_sequence alone on synthetic traces whose tool outputs were a few tokens long. The comparable row is sequence_stage_latency; fingerprinting real tool outputs dominates this wider figure, which is why it barely moves with w.

