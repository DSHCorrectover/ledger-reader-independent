#!/usr/bin/env python3
"""
Independent consumer-side reader for the #6099 decision-ledger schema.

Built by Correctover from the PHM-Audit/ledger-reader README (schema text)
alone — the reference prototype's implementation (ledger_reader.py) was
deliberately NOT read before this reader was completed, so that any
convergence/divergence between the two readers is informative as schema
feedback.

Checks (per the #6099 thread positions):
  C1  SHA-256 chain re-derivation (append-only)
  C2  rationale must be typed untrusted_text
  C3  confirmation id consumed at most once
  C4  explicit exit_state in {PASS, DEGRADE, VETO}; silent gaps rejected
  C5  per-call digest binding; aggregation rows rejected

Canonical digest rule (as documented in the reference README): SHA-256 over
a canonical JSON serialization of the entry with `self_digest` removed,
object keys sorted, UTF-8, no insignificant whitespace.

Deterministic: the report is JSON with sorted keys; running the reader
twice on the same ledger yields byte-identical reports. Zero dependencies,
Python 3.10+.

Exit codes: 0 = PASS, 1 = REJECT, 2 = FLAG (soft finding only).
"""
import hashlib
import json
import sys

EXIT_STATES = {"PASS", "DEGRADE", "VETO"}


def canonical_digest(entry: dict) -> str:
    payload = {k: v for k, v in entry.items() if k != "self_digest"}
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def read_ledger(path: str) -> dict:
    findings = []
    raw = open(path, "rb").read()
    try:
        ledger = json.loads(raw.decode("utf-8"))
    except Exception as e:  # structural corruption is itself a finding
        return {"verdict": "REJECT",
                "findings": [{"check": "C1", "entry": None,
                              "reason": f"ledger not parseable as JSON/UTF-8: {e}"}],
                "entries_checked": 0}
    if not isinstance(ledger, dict) or not isinstance(ledger.get("entries"), list):
        return {"verdict": "REJECT",
                "findings": [{"check": "C1", "entry": None,
                              "reason": "ledger shape invalid: expected object with entries[]"}],
                "entries_checked": 0}
    return {"ledger": ledger, "findings": findings}


def check(ledger: dict):
    findings = []
    prev_digest = None
    seen_confirmations = {}
    entries = ledger["entries"]
    for i, entry in enumerate(entries):
        eid = entry.get("entry_id", f"[{i}]")

        # C5: aggregation rows rejected; every entry must bind to a per-call digest
        if entry.get("row_type") == "aggregation":
            findings.append({"check": "C5", "entry": eid,
                             "reason": "aggregation row rejected: a verdict over a run destroys the per-call facts"})
        if "call_digest" not in entry or entry.get("call_digest") in (None, ""):
            if entry.get("row_type") != "aggregation":
                findings.append({"check": "C5", "entry": eid,
                                 "reason": "per-call digest binding missing (no call_digest)"})

        # C1: chain re-derivation
        recomputed = canonical_digest(entry)
        stored = entry.get("self_digest")
        if stored != recomputed:
            findings.append({"check": "C1", "entry": eid,
                             "reason": "self_digest does not re-derive from entry bytes (append-only chain broken or tampered)"})
        if entry.get("prev_digest") != prev_digest:
            findings.append({"check": "C1", "entry": eid,
                             "reason": f"prev_digest mismatch: expected {prev_digest}, found {entry.get('prev_digest')!r}"})
        prev_digest = stored

        # C2: rationale must be typed untrusted_text
        typing = entry.get("field_typing")
        if isinstance(typing, dict) and "rationale" in typing:
            if typing["rationale"] != "untrusted_text":
                findings.append({"check": "C2", "entry": eid,
                                 "reason": f"rationale typed {typing['rationale']!r}, must be untrusted_text (evidence rather than narrative)"})

        # C3: confirmation id consumed at most once
        conf = entry.get("confirmation_id")
        if conf:
            if conf in seen_confirmations:
                findings.append({"check": "C3", "entry": eid,
                                 "reason": f"confirmation id {conf!r} already consumed at entry {seen_confirmations[conf]} (turns detection into prevention)"})
            else:
                seen_confirmations[conf] = eid

        # C4: explicit exit_state; silent gaps rejected
        es = entry.get("exit_state")
        if es not in EXIT_STATES:
            findings.append({"check": "C4", "entry": eid,
                             "reason": f"exit_state missing or not in {{PASS,DEGRADE,VETO}}: {es!r} (only one of them is honest)"})
    return findings, len(entries)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: independent_reader.py <ledger.json>", file=sys.stderr)
        return 2
    loaded = read_ledger(sys.argv[1])
    if "ledger" not in loaded:
        report = loaded
    else:
        findings, n = check(loaded["ledger"])
        report = {"reader": "correctover-independent-reader-0.1",
                  "ledger": sys.argv[1],
                  "entries_checked": n,
                  "findings": sorted(findings, key=lambda f: (f["check"], str(f["entry"]))),
                  "counts": {c: sum(1 for f in findings if f["check"] == c)
                             for c in ["C1", "C2", "C3", "C4", "C5"]}}
        report["verdict"] = ("PASS" if not findings
                             else "FLAG" if all(f["check"] == "C2" for f in findings)
                             else "REJECT")
    blob = json.dumps(report, sort_keys=True, ensure_ascii=False, indent=1).encode()
    digest = hashlib.sha256(blob).hexdigest()
    print(blob.decode())
    print(f"reader_self_digest: sha256:{digest}", file=sys.stderr)
    return {"PASS": 0, "FLAG": 2}.get(report.get("verdict"), 1)


if __name__ == "__main__":
    sys.exit(main())
