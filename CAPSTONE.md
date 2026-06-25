# ASHE as a Capstone — Building, Reviewing, and Scoping an Agent-Governance Protocol

This document frames ASHE for a "professionalizing agent production" audience. It is deliberately
honest about what is proven, what is stand-in, and what an independent review found. The thesis of
the capstone is not "I designed a perfect protocol" — it is **"I designed a protocol, subjected it to
adversarial review, and responded with engineering discipline."** That cycle *is* the professional
practice the work is meant to demonstrate.

---

## 1. The thesis

Sandboxes commoditized **isolation**. Isolation is not **authorization**. An agent inside a container
can still read every file, call every API, and exfiltrate every secret the container can reach. ASHE
is the missing layer above the sandbox:

- a **capability lease** (`capability ∧ intent ∧ scope ∧ identity`) issued to an agent,
- an out-of-band **broker** that mediates each action against that lease, fail-closed,
- a **signed receipt** that makes the interaction auditable forever.

Design stance: **bounded outcomes, not bounded cognition.** ASHE does not constrain what the model
*thinks*; it constrains what its actions can *do* and *proves* what they did. Vulnerabilities decouple
from impact.

## 2. The POC — what is actually built and independently verifiable

Everything below can be checked, not taken on faith:

| Claim | How to verify |
|---|---|
| **38/38 conformance**, Ed25519-signed receipt | `cd conformance && npm install && npm run conform`; then `node run.js --verify receipts/continuum-phase-3a.receipt.json` |
| **Real caged agent, real-time block-on-deny** | `cage/phase2c/aashe/evidence/` — a real `claude-haiku-4-5` agent under a `reviewer` lease; `code.write` BLOCKED (CAPABILITY_DENIED), target file unchanged (seed hash == post hash). API key never entered the cage (host-side proxy). |
| **End-to-end broker demo** (7/7) | `demo-harness/run-demo.js` — an agnostic broker enforces an agent operating a live `.well-known/ashe` website + app surface; P-256 receipts verify; irreversible elevation gated; out-of-scope denied. |
| **Live site** | https://ashe.phor.io — the "Proof" panel renders the exact signed receipt above, verbatim. |

A reviewer can open the site, read the signed receipt, clone the repo, and **re-derive that receipt
themselves.** Claims you can independently check, end to end — that is the bar.

## 3. The independent review

An external architecture review graded ASHE against the bar "is this a shippable standard?" Its
verdict, fairly summarized:

> **Strong architectural nucleus, premature protocol.** The artifact narrow-waist, capability leases,
> and receipt attestation are sound. But v0.8 tries to be nine things at once (spec + security model +
> web convention + dev product + governance charter + hardware framework + safety manifesto +
> adoption strategy), inflating scope and normative language. Novelty is *synthesis*, not new
> primitives. Cut scope before v1.0.

This review was not buried. It is reproduced and answered — because a capstone that hides its harshest
critique is weaker than one that engages it.

## 4. The response — what changed, what we accept, where we pushed back

**Verified before acting.** Every concrete claim in the review was checked against the spec rather
than accepted or dismissed:

- **Accepted + fixed (real defects):** cross-reference drift (intro said "three divisions" but a
  Division 0 exists; `§22`→`§23` deployment-profile refs); overclaimed normative language
  ("ASHE owns what is permitted" → "standardizes how it is expressed/mediated/evidenced"; "ASHE NEVER
  fails" → explicit fail-closed framing; "every observable action" → mediated syscall classes only).
- **Accepted as direction:** scope discipline. See `V1.0-SCOPE.md` — the v1.0 conformance floor is now
  declared as a tight core (artifact + receipt + lease) plus *optional* profiles; the tri-surface
  architecture is a roadmap, not the conformance floor.
- **Accepted + added:** an honest **"Prior art" section** in the spec (macaroons, OPA/Cedar,
  in-toto/SLSA, Sigstore, W3C VC, MCP, RFC 8615). The novelty is the integration contract, and saying
  so makes the work *more* credible, not less.
- **Pushed back (review overstated):** the "artifact vs receipt envelope is a soundness flaw" charge
  missed §C.3, which already expresses the receipt envelope in kernel terms, and §218, which honestly
  flags the verifier-generalization as out of scope. The "signature scope is dangerously
  underspecified" charge missed §99, which defines the scope precisely (references are *deliberately*
  additive/unsigned). Real tensions in wording — not unaddressed contradictions.

## 5. What this demonstrates

For a class about *professionalizing* agent production, the deliverable is not the protocol alone. It
is the **discipline around it**: a runnable POC with independently-verifiable claims; an anti-fabrication
standard (every visible claim traces to a committed artifact); a real security incident handled
correctly (a leaked key found, scoped, and rotated — the same failure class ASHE's own threat case
cites); and an adversarial review absorbed with scope cuts rather than defensiveness.

The honest one-line version: **ASHE is a portable capability-and-receipt layer for high-assurance
agent actions — proven at the core, scoped honestly, and reviewed in the open.**

## 6. Where to go next in this repo

- `VISION.md` — the conceptual argument (read first)
- `PROTOCOL-SPEC-v0.8-draft.md` — the normative spec (Division 0 = the artifact kernel)
- `V1.0-SCOPE.md` — the conformance floor + profiles
- `CASE-FOR-NOW.md` — the threat case with cited evidence
- `conformance/` — verify the receipt yourself
- `demo-harness/` — run the broker end-to-end
