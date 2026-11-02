# Research progress checkpoint — 2 November 2026

Current question: **what key-source claims can a bounded Python analysis support
with traceable evidence, and where should it retain uncertainty?** This is an
intermediate step toward usage-context research. The origin policy remains v0.2;
no general Python soundness, intent-inference or paper-readiness claim follows.

## Reproduced source observations

At the same 19 nominal development sites, source-only, AST and CPG each retain
one complete origin, 18 abstentions and no missing sites. The direct-expression
reference retains 17 abstentions and two missing sites. Candidate eligibility
and independent references are pending. The exporter fix below does **not**
improve these real-source counts.

The 27 designed-case matrix remains complete/partial/abstained: direct 2/0/25,
source-only 15/1/11, AST 19/1/7 and CPG 17/1/9. See the
[new machine record](../../research/python-key-origin/expanded-2026-10-30/development-observations-exporter-fix-2026-11-02.json).
Earlier records remain unchanged.

## Paired constructed controls

The driver creates three base families (literal, CSPRNG API and environment
configuration), with eight variants each: base, rename, alias, identity wrapper,
producer wrapper, unrelated RNG, overwrite after the sink and overwrite before
the sink. Expectations are fixed by construction before analysis. The 24
variants are **not independent samples** or independently reviewed ground truth.

| Condition | Before: constructed agreement / abstained | After: constructed agreement / abstained |
| --- | --- | --- |
| Source only | 18 / 6 | 18 / 6 |
| AST CALLS | 24 / 0 | 24 / 0 |
| CPG CALLS | 20 / 4 | 22 / 2 |

No unexpected origin assertion occurred in this constructed run. These counts
do not establish real-source accuracy or CPG superiority. The runner fails for
invalid evidence or unexpected constructed assertions; abstentions remain
descriptive coverage gaps.

The controls exposed a bug in **our normalization layer**: a source function
without calls could first enter the node map as a generic DFG neighbor.
`putIfAbsent` then retained its incidental `dfg` kind at a CALLS endpoint.
Seeding authoritative function declarations before generic references fixes the
two literal-wrapper controls. Both new regressions fail with the preserved old
JAR and pass with the rebuilt JAR.

Two remaining CPG abstentions involve identity helpers receiving RNG or
configuration results. Their exported CALLS targets lack source coordinates;
the policy rejects those witnesses. This is an unresolved integration/resolution
question, not proof of an upstream CPG bug. A separate exploratory nested-helper
call also lacked an accepted witness; it is outside the 24-case table and is not
presented as solved. DFG paths remain separate from origin inference.

See the [paired-control record](../../research/python-key-origin/expanded-2026-10-30/paired-controls-observations-2026-11-02.json).
Local before/after records are `output/paired-controls-2026-11-02-cpg` and
`output/paired-controls-2026-11-02-cpg-fixed`. These follow established
mutation-based evaluation ideas such as [MASC](https://amitsealami.com/MASC/);
the transformations themselves are not a novelty claim.

## All 18 unresolved source contexts

The [triage ledger](../../research/python-key-origin/expanded-2026-10-30/development-triage-2026-11-02.json)
contains **assistant source-inspection proposals**, not reference labels:

| Proposed primary context | Sites |
| --- | ---: |
| Direct password-derivation/helper/slice context | 10 |
| Parameter or decoding boundary | 3 |
| Object-state context | 3 |
| Unsupported RNG API plus effect barriers | 1 |
| Material recovered from encrypted input | 1 |

These primary contexts are not mutually exclusive ultimate causes: parameter
callers and object producers can also show derivation code. The auditor checks
identities, manifest membership, source hashes and excerpt fingerprints, not feasible
paths, receiver identity or interpretation correctness. Tampered sources/excerpts,
wrong targets/snapshots, reserved populations and reference-label promotion are
rejected by regression controls.

The three-category origin vocabulary does not represent general KDF outputs.
Useful coverage requires a specified derivation representation, receiver/caller
analysis and library contracts. Salt randomness must not become a direct-RNG
key claim. The ledger does not modify origin claims or human review slots.

## Review status and next decision

Four designed cases have a project-author review under historical model v0.1.
Its same-model and separate informational v0.2 comparisons remain local with the
unchanged original. No labels were automatically transferred to v0.2. A blank
v0.2 independent four-case source packet is ready; no completed independent
reviews are recorded. The 33 reserved candidates remain unscored, and no reserved
origin analyzer ran.

The next scientific decision is whether construction context should be modeled
separately from ultimate origin, followed by a defensible reference-labeling
procedure and held-out evaluation. Technical feedback can be requested now;
accuracy, novelty and submission-readiness claims remain unsupported.

## Reproduce and verify

```bash
python scripts/run-key-origin-controls.py --backend ast-lite --out-dir output/new-controls-ast
python scripts/run-key-origin-controls.py --backend fraunhofer-strict --out-dir output/new-controls-cpg
python scripts/audit-key-origin-triage.py --triage research/python-key-origin/expanded-2026-10-30/development-triage-2026-11-02.json --annotations research/python-key-origin/expanded-2026-10-30/development-review-template.json --manifest research/python-key-origin/expanded-2026-10-30/development-corpus.json --source-root output/expanded-study-sources --observations research/python-key-origin/expanded-2026-10-30/development-observations-model-v2.json
```

Strict CPG needs the Python/JEP/JVM runtime and rebuilt exporter; see
[reproducibility](../REPRODUCIBILITY.md). Sources are parsed, not executed. Host
validation passed **224 tests**, with five environment-specific Python/JEP skips;
all five integration controls passed in Docker. CI includes paired controls and
the ledger audit. Passing checks is separate from scientific validation. The
active [method snapshot](../../research/python-key-origin/evaluation-freeze.json)
and [previous snapshot](../../research/python-key-origin/evaluation-freeze-v4.json)
retain the tooling change without altering reserved references.
