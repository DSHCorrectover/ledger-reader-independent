# Independent reader — reproduction record

`independent_reader.py` was written from the schema text in
[PHM-Audit/ledger-reader](https://github.com/PHM-Audit/ledger-reader)'s README
only (checks table C1–C5 + the documented canonicalization rule). The reference
implementation `ledger_reader.py` was **not read** before this reader was
completed, committed, and its results fixed below.

Independence discipline and COI statement: Correctover (Guigui Wang) is the
author of the [verifier-divergence corpus](https://github.com/DSHCorrectover/verifier-divergence-corpus)
and a google/adk-python#6099 thread participant, but **not** a co-designer of
this ledger schema and not involved in the PHM-Audit prototype.

Canonicalization calibration: the documented rule (sorted-keys JSON minus
`self_digest`, UTF-8, no insignificant whitespace) reproduced all stored
`self_digest` values on the first calibration pass — no parameter search needed.

## Fixture results (each run twice; reports byte-identical)

| fixture | reference expected | independent reader | findings | reader self-digest |
|---|---|---|---|---|
| `ledger_valid` | PASS | PASS | {} | `sha256:8d719…` |
| `ledger_attack_chain` | REJECT (C1) | REJECT | {"C1": 1} | `sha256:405ac…` |
| `ledger_attack_reused_confirmation` | REJECT (C3) | REJECT | {"C3": 1} | `sha256:9a037…` |
| `ledger_attack_rationale_typed` | FLAG (C2) | FLAG | {"C2": 1} | `sha256:4ba3c…` |
| `ledger_attack_silent_gap` | REJECT (C4) | REJECT | {"C4": 1} | `sha256:ea31a…` |
| `ledger_attack_aggregation` | REJECT (C5) | REJECT | {"C5": 1} | `sha256:67828…` |

Every single-tamper attack fixture produced exactly one finding, attributed to
its check. Verdict mapping: PASS=0 / REJECT=1 / FLAG=2 (C2 is the soft check).

## Mutation self-test

- corrupt a `call_digest` without updating `self_digest` → C1 fires (REJECT) ✓
- reuse a confirmation id across entries (synthetic) → C3 fires ✓
- a reader that cannot go red is decoration: both mutations were run against
  this implementation before publication.

## Notes (schema feedback, not defense of our implementation)

1. C5 as implemented has two prongs: explicit `row_type: "aggregation"`
   rejected, and any per-call entry missing `call_digest` rejected. The attack
   fixture set exercises only the first prong.
2. C2 severity: rationale-typing violations map to FLAG, matching the
   reference's expected-verdict table; if the schema standardizes severity,
   the mapping should be pinned in the spec.
3. `field_typing` semantics beyond `rationale` are unspecified in the current
   text; our reader only enforces the documented `rationale` rule.

Fixtures in `fixtures-ref/` are copied from PHM-Audit/ledger-reader (MIT) for
reproduction convenience; all credit for the fixture set and the schema
discussion belongs to its authors.
