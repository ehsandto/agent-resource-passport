# AgentResourcePassport

A reusable GenLayer primitive that certifies whether an authenticated agent's requested resource is mission-aligned, necessary, risk-bounded, and dependency-complete.

Validators independently fetch content-addressed public evidence and rebuild the complete resource certificate. Consensus requires exact equality of source status/hash, request identity, declared and observed dependencies, hidden dependencies, semantic classifications, decision, and record fingerprint.

## Reviewer-facing invariants

- Only the passport operator can create requests or revoke active resources.
- Request IDs and version slots are reserved before analysis and cannot be overwritten.
- Every finalized outcome, including unavailable evidence and dependency conflicts, is stored.
- Hidden dependencies always prevent approval.
- The active pointer changes only for `APPROVED` certificates.
- `verify_resource_passport` includes caller-selected version freshness.
- Free-form explanations never affect state.
- The repository contains exactly one Python contract candidate.

See [architecture](docs/ARCHITECTURE.md), [security](docs/SECURITY.md), and the [research-agent example](examples/research-agent.json).

StudioNet deployment and finalized certificate: [live proofs](LIVE_PROOFS.md).

## Validation

```powershell
genvm-lint check contracts/AgentResourcePassport.py
node tests/invariants.mjs
```
