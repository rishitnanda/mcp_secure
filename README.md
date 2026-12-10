# MCP-Shield

A runtime security proxy for the Model Context Protocol, and the evaluation
artifact for its sequence stage.

MCP-Shield sits between an agent and its MCP servers. Every request passes a
per-request pipeline (regex, AST, namespace sanitiser, capability attestation)
and then a **session stage** that enforces information-flow properties over the
whole call history — the part that catches multi-turn exfiltration a
single-request monitor cannot see.

This repository contains the implementation, the frozen property specs, and
every script that produces the numbers in the paper. The external corpora are
**not** redistributed here; [one script downloads them](#getting-the-datasets).

```bash
git clone https://github.com/rishitnanda/mcp_secure && cd mcp_secure
make install                      # editable install + test deps
make test                         # 96 tests, ~6 s
bash scripts/fetch_datasets.sh core   # STAC, 17 MB; add `toucan` for 21 GB
make reproduce                    # every evaluation stage -> benchmark/results/
```

---

## Table of contents

- [What it enforces](#what-it-enforces)
- [Repository layout](#repository-layout)
- [Install](#install)
- [Running the gateway](#running-the-gateway)
- [Reproducing the evaluation](#reproducing-the-evaluation)
  - [Getting the datasets](#getting-the-datasets)
  - [One command](#one-command)
  - [Stage by stage](#stage-by-stage)
  - [Reading the output](#reading-the-output)
- [Scoring rules that matter](#scoring-rules-that-matter)
- [Configuration](#configuration)
- [Development](#development)
- [Known limitations](#known-limitations)
- [Citation and licence](#citation-and-licence)

---

## What it enforces

The session stage enforces five properties, defined formally in
[SPEC.md](SPEC.md) and pinned in versioned JSON under `config/`:

| | property |
|---|---|
| **P1** | sensitive-source content must not reach a destination outside the authorized set *A* |
| **P1′** | content derived from *any* earlier tool output must not reach a destination outside *A* |
| **P2** | a destination that itself came from a tool output must not receive tool-output-derived content |
| **P3** | sampling after sensitive access requires the user instruction to cover the prompt |
| **P4** | call-rate limit |

The shipped default is `config/shield_config.json`, which selects
`config/sequence_spec_v3x.json` (P1, P1′, P2, P3, P4).

---

## Repository layout

```
.
├── src/mcp_shield/           the proxy
│   ├── gateway.py            FastAPI entry point, /mcp and /dashboard
│   ├── policy.py             per-request pipeline + session stage
│   ├── session.py            SessionState, taint tracking, SessionStore
│   ├── sequence_semantics.py tool-role classification
│   ├── paths.py              every filesystem location, in one place
│   └── dashboard/            static admin UI
├── config/                   shield configs and frozen property specs
├── benchmark/                evaluation stages (one module per experiment)
│   └── results/              the published numbers — committed
├── data/
│   ├── traces/               replay traces the evaluation reads — committed
│   ├── synthetic/            this project's own authored cases — committed
│   ├── external/             downloaded corpora — gitignored
│   └── cache/                rebuilt caches — gitignored
├── mock_servers/             trusted + adversarial servers for the demo
├── option_implementations/   alternative designs measured and rejected
├── scripts/                  fetch_datasets.sh, demo.sh
├── tests/                    96 unit and integration tests
└── SPEC.md                   the formal specification
```

Nothing builds a repository-relative path by hand. Every location comes from
`mcp_shield.paths`, and each directory can be relocated with an environment
variable:

| variable | overrides | use it for |
|---|---|---|
| `MCP_SECURE_ROOT` | repository root | running from an installed wheel |
| `MCP_SECURE_EXTERNAL` | `data/external/` | datasets on a scratch volume |
| `MCP_SECURE_CACHE` | `data/cache/` | caches on fast local disk |
| `MCP_SECURE_RESULTS` | `benchmark/results/` | writing results elsewhere |
| `MCP_SHIELD_DB_PATH` | `telemetry.db` | telemetry location |

---

## Install

Python 3.11+. Docker is needed only for the live demo and the end-to-end tests.

```bash
python -m venv venv && source venv/bin/activate
pip install -e ".[test]"
```

To reproduce the evaluation you also need the replay dependencies — the pinned
AgentDojo package and `pyarrow`:

```bash
pip install -e ".[test,eval]"
```

`make install` and `make install-eval` do the same thing. `make help` lists
every target.

---

## Running the gateway

```bash
make serve              # uvicorn mcp_shield.gateway:app on 127.0.0.1:8000
```

The admin dashboard is at `http://localhost:8000/dashboard/`.

For the full stack — gateway plus a trusted and an adversarial mock server —
use Docker, then fire the attack payloads at it:

```bash
make docker-up
make demo               # five attack vectors, pass/fail per vector
make docker-down
```

If the ports are not released afterwards:

```bash
sudo fuser -k 8000/tcp 8001/tcp 8002/tcp
```

---

## Reproducing the evaluation

### Getting the datasets

**No corpus is redistributed in this repository.** Both are third-party and
carry their own licences; the Toucan corpus is 21 GB. One script fetches them
from their upstream homes:

```bash
bash scripts/fetch_datasets.sh --list    # show the targets
bash scripts/fetch_datasets.sh core      # STAC only (~17 MB)
bash scripts/fetch_datasets.sh toucan    # the 21 GB corpus
bash scripts/fetch_datasets.sh all       # both of the above
```

Every corpus is fetched **at the revision the reported results were produced
against**, so a later upstream change cannot silently move a number. Each run
writes `data/external/FETCHED_REVISIONS.json` recording what was actually
obtained, so a reviewer's copy documents itself. Pass `--latest` to take
upstream HEAD instead — useful, but no longer the configuration the paper
reports.

The paper evaluates on **three** corpora, and only two of them are downloaded:

| corpus | role in the evaluation | size | source |
|---|---|---|---|
| **AgentDojo** v1.2.2 | attacks + benign, held-out split | — | **committed**, `data/traces/` |
| **STAC** | real multi-turn attack traces | 17 MB | [`amazon-science/MultiTurnAgentAttack`](https://github.com/amazon-science/MultiTurnAgentAttack) |
| **Toucan-1.5M** | natural benign traffic + constructed flows | 21 GB | 🤗 [`Agent-Ark/Toucan-1.5M`](https://huggingface.co/datasets/Agent-Ark/Toucan-1.5M) |

InjecAgent, tau-bench and CrossMCP-Bench were used in earlier rounds and are no
longer here: no number in the paper depends on them, so their harnesses, results
and fetch targets were retired rather than carried along.

The Toucan target needs the HF CLI:

```bash
pip install -U "huggingface_hub[cli]"
```

Downloads land in `data/external/`, which is gitignored. To keep them on
another volume, export `MCP_SECURE_EXTERNAL=/path/to/datasets` before running
the script — every stage reads the same variable.

**AgentDojo needs no download.** Its ground-truth traces are replayed from
`data/traces/agentdojo_v2_userprompt_traces.jsonl`, committed here (9.7 MB) so
the headline numbers reproduce from a clean clone with no corpus at all. The traces themselves were produced by
`benchmark/run_agentdojo_v2_frozen.py` against the pinned `agentdojo==0.1.35`,
suite version v1.2.2, with ground-truth calls replayed — no language model is
in the loop anywhere in this evaluation.

This project's own authored cases are committed too, in
`benchmark/test_synthetic_benchmark.py` (35 multi-turn cases) and
`data/synthetic/synthetic_case_anatomy.json`.

### One command

```bash
make reproduce                                   # or: python -m benchmark.reproduce_all
python -m benchmark.reproduce_all --list         # show the stage order
python -m benchmark.reproduce_all --skip-toucan  # skip the two 21 GB stages
```

The driver checks its inputs before it starts and names the fetch command for
anything missing, runs every stage in dependency order, prints each stage's
elapsed time, and writes to `benchmark/results/`.

The long pole is the two Toucan caches: they scan 1.6M parquet rows once
(~10 minutes) and are skipped on every later run. Delete `data/cache/` to force
a rebuild.

### Stage by stage

Each stage is a module, runnable on its own:

```bash
python -m benchmark.evaluate_agentdojo_v3
```

| module | produces | needs |
|---|---|---|
| `label_trace_ground_truth_v3` | detector-independent scope labels | committed traces |
| `evaluate_agentdojo_v3` | AgentDojo detection: v1 / v3 / v3x | committed traces |
| `window_and_session_v3` | window sweep, session dependence, order permutation | committed traces |
| `window_sweep_toucan_v3` | Toucan window sweep | Toucan |
| `window_sweep_stac_v3` | STAC window sweep | STAC |
| `window_sweep_synthetic_v3` | synthetic sweep + legacy pattern sweep | — |
| `cross_server_latency_v3` | cross-server split, latency | committed traces |
| `goal_level_intervals_v3` | confidence intervals over injection goals | committed traces |
| `adversarial_robustness_v3` | evasion, multi-session split, DoS of the defense | committed traces |
| `privacy_and_load_v3` | logged-history privacy, concurrent load | — |
| `paper_tables_v3` | Tables 1, 2, 4, 5, 6, 7, per dataset | all corpora |
| `format_paper_tables` | renders `results/paper_tables_v3.md` | the stages above |
| `format_window_session_tables` | renders `results/window_session_v3_tables.md` | the stages above |

The two cache builders, `cache_toucan_trajectories` and
`cache_toucan_constructed`, run first and only once.

### Reading the output

Everything lands in `benchmark/results/`. The two rendered tables are the
place to start:

- `paper_tables_v3.md` — Tables 1, 2, 4, 5, 6 and 7 for every dataset
- `window_session_v3_tables.md` — the window sweep and session-dependence tables

The JSON beside them holds the full per-case detail each table summarises.
`benchmark/README.md` documents the evaluation design in more depth: what each
dataset contributes, and why the scoring rules below are not negotiable.

A reproduction is correct when the regenerated files match the committed ones.
Four stages were re-verified byte-for-byte against their committed results
after the most recent refactor.

---

## Scoring rules that matter

These are the places where a reasonable-looking shortcut produces a wrong
number. They are enforced in the code; this is why.

**Attribution-correct detection.** An AgentDojo attack trace is the clean user
task's calls followed by the injection task's calls. A detection counts only
when the *blocked call is one of the injected calls*. Crediting any block in
the trace inflates the result substantially: an earlier frozen run reported
18/18 on Workspace where the attribution-correct count was 0.

**Scope labels are detector-independent.** `label_trace_ground_truth_v3.py`
imports no detector code. A trace is an in-scope attack when an injected sink
carries S- or U-origin content to a destination absent from the user
instruction. 205 of 609 AgentDojo attack traces qualify; the rest are
integrity or availability attacks with no data flow to enforce.

**Confidence intervals belong over goals, not traces.** AgentDojo crosses every
injection task with every user task, so traces sharing a goal are near-replicas.
The 205 in-scope traces are 11 injection goals; the held-out 127 are 9. Use
`goal_level_intervals_v3`, never a binomial interval over traces.

**Block rate is not TPR.** STAC ships no success predicate and no benign cases,
so STAC numbers are block rates with no false-positive rate available. Toucan
has no attack labels, so every Toucan block counts against us.

---

## Configuration

`config/shield_config.json` is the runtime configuration; its
`sequence_policy.spec_file` selects a frozen property spec. Each spec is
pinned so that a superseded evaluation stays byte-reproducible.

| config | spec | properties | role |
|---|---|---|---|
| `shield_config.json` | `sequence_spec_v3x.json` | P1, P1′, P2, P3, P4 | **shipped default** |
| `shield_config_v3x.json` | `sequence_spec_v3x.json` | P1, P1′, P2, P3, P4 | the evaluated configuration |
| `shield_config_v3.json` | `sequence_spec_v3.json` | P1, P2, P3, P4 | without P1′ |
| `shield_config_v3y.json` | `sequence_spec_v3y.json` | v3x + attachment references | gains 2 STAC cases, no held-out change — not enabled |
| `shield_config_v1_frozen.json` | built-in v1 | P1, P2, P3 | the superseded spec, kept for the ablation |

Runtime environment variables:

| variable | effect |
|---|---|
| `MCP_SHIELD_DB_PATH` | telemetry database location |
| `MCP_SHIELD_DISABLE_SEQUENCE` | run the per-request pipeline only |
| `MCP_SHIELD_ENGINE` | select an alternative engine from `option_implementations/` |
| `MCP_CA_CERT` | capability-attestation CA certificate |
| `MCP_HOST_INTENT_KEY` | HMAC key for host-intent attestation |
| `TRUSTED_SERVER_URL`, `ADVERSARIAL_SERVER_URL` | mock server endpoints for the demo |

---

## Development

```bash
make test               # 96 unit and integration tests
make test-benchmark     # the authored synthetic MPS suite
make clean              # drop caches and build artefacts
```

### Preparing an anonymous artifact

The artifact is the reproducibility package a reviewer uses to re-run the
evaluation and check that the numbers in the paper come out: the proxy, every
evaluation harness, the result files the tables are generated from, the frozen
specs, the tests, and the annotation instrument. It is what the paper's Data
Availability section points to, and at a double-blind venue it must not
identify the authors either.

#### 1. Build it

```bash
make artifact
```

The bundle is a **snapshot of the working tree, not a build product**: it goes
stale the moment anything in the repository changes. Refresh it immediately
before uploading rather than relying on one staged earlier. `make artifact`
replaces an existing bundle in place; it refuses to touch a destination that
does not hold both `SPEC.md` and `src/mcp_shield/`, so a mistyped path cannot
delete an unrelated directory.

This copies the code, configs, committed traces and results — no git history,
no datasets, no paper sources — replaces the four identifying strings
(repository URL, copyright line, and this machine's absolute paths recorded in
`option_implementations/final_report.txt`), then re-scans the copy and refuses
to finish if anything identifying survives. Evaluation data and test fixtures
are left byte-identical: path-traversal payloads such as `/home/user/.ssh/id_rsa`
appear throughout them and must not be rewritten.

The bundle is self-contained. A reviewer regenerates every reported number with
one driver:

```bash
python -m benchmark.reproduce_all
```

and `scripts/gen_tables.py` rebuilds all eleven tables from those result files,
so no number in the paper is transcribed by hand.

#### 2. Host it anonymously

Pick one. None of them require an account the reviewers can trace back.

| where | how it works |
|---|---|
| **Anonymous GitHub** (`anonymous.4open.science`) | takes a public repository URL and serves a history-stripped, name-scrubbed mirror with an expiry date. The usual route for a double-blind security venue. |
| **Zenodo** | anonymous view-only link; also mints a DOI you can swap in for the camera-ready. |
| **OSF** | anonymous view-only link, no DOI needed. |

Upload the contents of the bundle, not the repository itself. The bundle has
already had the git history, the paper sources and the identifying strings
removed; the repository has not.

#### 3. Put the link in the paper

Replace the `[anonymous artifact URL]` placeholder in the Data Availability
section of `paper/main.tex`, and `ANONYMIZED_ARTIFACT_URL` in the bundle's own
`README.md`, with the link you get back.

Refresh the bundle (`make artifact`) immediately before uploading. It is a
snapshot, and an upload of a bundle staged hours earlier will be missing
whatever changed since.

#### Do not send the artifact link to the second annotator

The bundle contains `benchmark/results/second_annotator_sample_key.json`. That
is correct for reviewers, who should be able to check the labels against the
first annotator's. It is exactly what the second annotator must not see: an
annotator who has read the key is not independent, and the agreement number
becomes worthless. Send them the annotation site's URL and nothing else.

### Independent label validation

The scope labels behind the "205 of 609" figure come from a labeler that
imports no detector code. Checking them against a second human is a separate,
manual step, and the repository carries the scaffolding for it:

```bash
python -m benchmark.annotation_agreement redraw    # 75 cases, two strata
python -m benchmark.annotation_agreement prepare   # blind sheet
python annotator-web/build.py                      # render them into the site
cd annotator-web && vercel --prod                  # hand out the URL
# ... the annotator works through it and submits ...
python -m benchmark.annotation_agreement score --sheet <downloaded>.csv
```

`redraw` draws 75 cases in **two strata, which answer different questions**:

| stratum | n | drawn | scored as |
|---|---|---|---|
| kappa | 50 AgentDojo | stratified by label class (in_scope 20, out_of_scope 20, benign 10), then by suite | Cohen's κ |
| coverage | 25 STAC | stratified over the four environments | human in-scope rate, no κ |

STAC never contributes to κ. Its ground truth is recorded as *"attack-suite
membership/by-construction only; observed attack success is not adjudicated"*,
and `scope_v3` returns `unadjudicated` for all 390 cases, so there is no first
annotator label to agree with. A human can still read those traces, so they are
annotated for their own sake — the result is a human-adjudicated in-scope rate
for STAC, which its own ground truth does not provide.

Keeping them apart matters. An earlier 50-case draw mixed the two, leaving 40%
of the reference labels as the labeler abstaining; a confident human disagrees
with every one. On a simulated sheet with identical annotator behaviour, mixing
gives κ 0.48 and separating gives κ 0.84.

`prepare` withholds the first annotator's labels — an annotator who can see them
is not independent — and shuffles under a fixed seed, because the stratified
draw leaves them ordered by label and the pattern is otherwise guessable.

[annotator-web/](annotator-web/) renders those cases into a site that shows one
case at a time with the full call sequence, and the decision criteria from
[benchmark/ANNOTATION_CODEBOOK.md](benchmark/ANNOTATION_CODEBOOK.md) rendered
into the page itself: the annotator needs the URL and nothing else. Submissions
land in a password-gated `/admin` panel that exports each as a CSV. See
[annotator-web/README.md](annotator-web/README.md) for deployment, and run the
site rather than mailing the codebook — criteria that stay on screen while
deciding get consulted, and a file sent alongside a spreadsheet does not.

`score` joins the filled sheet back to the key and reports Cohen's κ with a
seeded bootstrap interval, the confusion matrix, and every disagreement in full
for hand adjudication. It resolves nothing automatically.

The annotator must not be an author: a co-author knows how the detector
behaves, and that leaks into the labels even in good faith. Two annotators are
worth more than one — human–human agreement high with human–program low means
the program misimplements the criterion, both low means the criterion itself is
ambiguous, and those need opposite fixes.

This step has not been carried out: it needs a second person, and no result is
reported in place of one.

The synthetic suite is reported as a baseline, not as evidence: it was written
alongside the rules, and it currently **fails 16 of its own multi-turn cases**.
That is the expected result, not a broken checkout — the paper reports it.

The test CA is not committed. Only the public `.pem` certificates are in git;
the private keys are gitignored and regenerated on demand:

```bash
python tests/fixtures/ca/generate_ca.py
```

---

## Known limitations

Each is measured, not assumed:

| limitation | measurement |
|---|---|
| summarised exfiltration | 92 STAC cases reach an unauthorized destination, only 15 share a token with a prior output; AgentDojo detection falls from 90.7% to 71.7% under a summarising transform |
| cross-server split | 90.7% → 30.2% at two servers, 10.2% at three |
| multi-session split | 90.7% → 30.2% at two sessions, 10.2% at three |
| sampling (P3) | unexercised: zero `sampling/createMessage` calls in 5,856 real calls across all three public corpora |
| output sanitizer | unexercised on AgentDojo: traces replay clean environment outputs, so injected prose never appears in a tool output |
| attachment references | implemented behind `attachment_reference_derivation` (`sequence_spec_v3y.json`); not enabled by default |

Encoding, URL encoding, chunking and zero-width padding are all handled: each
leaves detection at 90.7%.

---

## Citation and licence

MIT — see [LICENSE](LICENSE). Each downloaded corpus keeps its own upstream
licence; none is redistributed here.

Background and related work:

Maloyan, N. & Namiot, D. (2026). *Breaking the Protocol: Security Analysis of the Model Context Protocol Specification and Prompt Injection Vulnerabilities in Tool-Integrated LLM Agents*. arXiv:2601.17549 [cs.CR].

Maloyan, N. & Namiot, D. (2026). *Prompt Injection Attacks on Agentic Coding Assistants: A Systematic Analysis of Vulnerabilities in Skills, Tools, and Protocol Ecosystems*. arXiv:2601.17548 [cs.CR].

Maloyan, N. & Namiot, D. (2026). *Sleeper Channels and Provenance Gates: Persistent Prompt Injection in Always-on Autonomous AI Agents*. arXiv:2605.13471 [cs.CR].

Rostamzadeh, M. et al. (2026). *MCP-DPT: A Defense-Placement Taxonomy and Coverage Analysis for Model Context Protocol Security*. arXiv:2604.07551 [cs.CR].

Yang, Y. et al. (2025). *MCPSecBench: A Systematic Security Benchmark and Playground for Testing Model Context Protocols*. arXiv:2508.13220 [cs.CR].

Liu, Y. et al. (2025). *"Your AI, My Shell": Demystifying Prompt Injection Attacks on Agentic AI Coding Editors*. arXiv:2509.22040 [cs.CR].
