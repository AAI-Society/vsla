# VSLA specification v1.0

**VSLA** (Vulnerability-disclosure Supply-chain Levels for Agents, said "vee-salsa") is a graded framework for
the trustworthiness of a vulnerability disclosure that a machine produced and a machine will consume. It is to
machine-to-machine coordinated vulnerability disclosure what [SLSA](https://slsa.dev) is to builds: a ladder of
levels, a set of requirements per level and per role, a provenance format, a threat model that says which
level does what against which attack, and a verification procedure that turns a *claimed* level into a
*verified* one.

| Document | What it defines |
|---|---|
| [Terminology](terminology.md) | finder, disclosure platform, maintainer, statement, track, pillar, expectation, countersigner allowlist |
| [Levels](levels.md) | L0 Unattested · L1 Attested · L2 Trusted · L3 Hardened, the three pillars, and where the SLSA analogy breaks |
| [Tracks](tracks.md) | the Finding track and the Patch track |
| [Families and description formats](families.md) | what a vulnerability family defines, the `software` family, the typed `description`, the format registry, and the checks a platform gains from a structured description |
| [Requirements](requirements.md) | normative requirements with stable ids (`VSLA-F-*`, `VSLA-P-*`, `VSLA-V-*`) |
| [Provenance](provenance.md) | the `https://vsla.dev/provenance/v1` predicate, profiles, the DSSE envelopes (statement, receipt, ledger entry, weight attestation), the Merkle transcript, the trust ledger, the environment quote |
| [Verification](verification.md) | how a receiver computes a verified level, which checks are external and which structural, and why claimed ≠ verified |
| [Threats](threats.md) | the threat table of 28 threats: defeated, recorded or mitigated, at which level, and what no level fixes |
| [Trust rubric](trust-rubric.md) | the score within a level, how it is computed, the floors, and the known ways to game it |
| [FAQ](faq.md) | why not sign the report, what L1 proves, why a TEE, why not a bounty, what about humans |

The JSON Schema for the predicate is at [`/schema/vsla-provenance-v1.schema.json`](../../schema/vsla-provenance-v1.schema.json);
the registry of families, description formats and prerequisite facts is at
[`/schema/description-formats.json`](../../schema/description-formats.json);
signed example statements on both tracks at every level are under [`/schema/examples`](../../schema/examples), and
[`/src/vsla/verifier.py`](../../src/vsla/verifier.py) (installed as `vsla-verify`) is the reference verifier that checks them.

Key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in RFC 2119.

## Status

Version 1.0, revision 5 (2026-12). Five revisions are in force. Revision 3 changed what the levels mean (see its entry
below); revision 5 adds only optional features.

1. **Revision 1** (2026-10-30): the first draft.
2. **Revision 2** (2026-10-31): revised after two adversarial reviews.
3. **Revision 3**: revised after a second-round review. The receipt is bound to the platform key the statement
   names, and ledger entries to the finder key, the track and `seq` order; countersigners are counted per operator;
   payloads are canonical (RFC 8785); the receipt and ledger entry are DSSE envelopes; the enclave key is derived
   from the quote; API-served models cap the Environment pillar at L2; the threat table distinguishes defeated from
   mitigated from recorded; the trust rubric is v1.3.
4. **Revision 4**: revised after a third round. The finder's operator owns the ledger index; every window is judged
   at one evaluation instant `t_eval` fixed by the anchor; two anchor forms are named and log inclusion is required
   for a required anchor; `successor` and `revoke` are implemented; the self-reported score is no longer consulted.
5. **Revision 5** (2026-12): names vulnerability [families](families.md) and makes `software` the default; adds an
   optional typed `description`, with `subject[0]` restated as the description format's identity digest; adds a
   registry of description formats; adds the platform's checks of a structured description (VSLA-P-19); and adds
   reproduction prerequisites (`reproduction.requires`, VSLA-F-23) with a sixth re-execution status,
   `not-applicable`, on which a `false-positive` is not allowed to rest. Every addition is optional and no level changes. A
   statement written before revision 5 verifies as before; a verifier that holds the earlier schema fails E1 on a
   statement that uses an addition. The reference verifier does not yet implement a format other than `report`.

The threat table lists 28 threats. Nothing has been measured yet.

The first implementation is [qudisclose](https://github.com/quome-cloud/qudisclose). The design rationale is in
the [paper](../../paper/vsla.pdf).
