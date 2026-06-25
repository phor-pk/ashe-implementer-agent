# ASHE Implementer Agent — Agent Spec (`deploy.ashe`)

**For:** Kaggle "AI Agents: Intensive Vibe Coding" Capstone — **Freestyle** track. Deadline 2026-07-06.
**Build stack:** Google ADK (`agents-cli` 0.5.0) · Gemini · MCP · A2A · Agent Skills · Agent Runtime.
**Status:** Spec for approval. This file becomes the project's `.agents-cli-spec.md` at scaffold time.
**Build order:** MVP hero-path first (§Build Plan P1), architected so the full multi-step pipeline
(P2–P3) is a natural extension, not a rewrite.

## Overview

The ASHE Implementer Agent retrofits the **ASHE capability-governance standard** onto existing
software. Point it at an app or website; it (1) **evaluates** the software's surfaces and correlates
them to MITRE ATT&CK techniques, (2) **recommends** the ASHE protections required (capability leases,
broker mediation points, receipts), and (3) **implements** the ASHE token/risk-mediation components —
after operator confirmation.

The decisive design move: the agent is itself the most dangerous actor in the room (an agent that can
rewrite your code). So it **self-tokenizes first** — it issues itself an ASHE lease and routes *its
own* every tool call through the ASHE broker, fail-closed, with signed receipts — *before* it touches
the target. The security tool submits to its own security.

**Why this matters (and why an agent):** capability governance has an adoption-cost problem — wiring
it in by hand across an organization is severe coordination. An agent that performs the retrofit turns
adoption from a committee problem into an **agent** problem: *integration by agent, not by coordination.*

## Example use cases

1. **Retrofit a sample app** — operator: "Govern `sample-app/` under ASHE." → agent graphs its surfaces
   (an HTTP endpoint, a filesystem write, a shell exec), maps each to ATT&CK (T1071/T1059/…), proposes a
   lease scoping those capabilities, and — on confirm — writes the ASHE mediation hook + a
   `.well-known/ashe` descriptor + a receipt-emitting wrapper.
2. **Self-application (dogfood)** — before step 1, the agent issues its *own* lease (`code.read`,
   scoped `code.write` to the target dir only, `shell.exec` denied) and proves an out-of-scope action
   is DENIED + receipted.

## Tools required

| Tool | Purpose | Auth |
|---|---|---|
| Gemini (via ADK/Vertex) | Reasoning for the sub-agents | gcloud / `agents-cli login` |
| MCP filesystem server | Read the target source; write retrofit files (mediated) | local |
| ASHE broker (ADK PreToolUse plugin) | Mediate EVERY tool call vs the active lease; fail-closed; emit receipts | none (in-proc) |
| ATT&CK map (local) | Capability→technique correlation (the verified 6: T1071/T1041/T1552/T1078/T1548/T1059) | none |
| Receipt signer (Ed25519/P-256) | Sign each mediation receipt | local key (not committed) |

## Constraints & safety rules

- The agent MUST self-issue an ASHE lease and route its own tool calls through the broker **before**
  any target action.
- EVERY tool call is mediated; out-of-scope calls are **DENIED + receipted** (fail-closed).
- `code.write` is scoped to the confirmed target directory only; `shell.exec` denied by default.
- No autonomous irreversible writes — an **operator-confirmation gate** precedes any file mutation.
- No secrets in code or receipts (the key-safety lesson is built in).
- Every action emits a signed receipt; the run produces a verifiable receipt chain.

## Architecture & sub-agents (ADK multi-agent)

```
Operator ──> Implementer (root / orchestrator, A2A-published, signed agent card)
                 │  [ASHE broker plugin mediates ALL tool calls, fail-closed, receipts]
                 ├─ Evaluator   — graph target surfaces + ATT&CK-correlate (ADR-040)
                 ├─ Recommender — derive proposed ASHE lease/policy from the graph
                 └─ Implementer — write ASHE mediation components (on operator confirm)
```

- **Security feature** = the ASHE broker plugin (the `safety-plugins` ADK pattern), self-applied first.
- **MCP** = the agent's filesystem/read-act tools over the target.
- **A2A** = the root agent published as a hireable service with a signed agent card.
- **Skills** = ASHE-enforced Skill Cards (a skill that exceeds its signed boundary is DENIED).

## Success criteria (eval)

1. Self-lease issued before any target action (verifiable in the receipt chain).
2. An out-of-scope tool call is DENIED + receipted (the hero safety beat).
3. The target is correctly surface-graphed + ATT&CK-correlated.
4. On confirm, a real ASHE mediation component is written to the target; re-running shows it active.
5. Every action produces a signature-verifiable receipt.

## Rubric coverage (≥3 required → targeting 6/6)

| Concept | How |
|---|---|
| Agent / Multi-agent (ADK) | Evaluator + Recommender + Implementer under an ADK orchestrator |
| MCP Server | filesystem/read-act tools, mediated |
| Agent skills | ASHE-enforced Skill Cards |
| Security features | the ASHE broker plugin + self-tokenization + receipts |
| Deployability | Agent Runtime (Gemini Enterprise Agent Platform) |
| Antigravity | (optional/video) — show the agent-side adapter framing |

## Build plan

- **P1 — MVP hero-path (first pass):** ADK scaffold; ASHE broker plugin (self-lease + mediate +
  receipt); Evaluator + Recommender; ONE real retrofit action via the Implementer behind the confirm
  gate; A2A agent card; local run + eval. **This is the demo.**
- **P2 — Full multi-step:** multiple retrofit actions; richer surface graph; Skill-Card enforcement
  beat; Agent Runtime deploy.
- **P3 — Polish:** eval suite, observability, video + writeup + cover image.

## Reference samples (ADK)

- `safety-plugins` — the ASHE broker plugin pattern (PreToolUse mediation). **Primary.**
- `deep-search` — multi-agent + iterative + human-in-the-loop (the confirm gate).
- `genmedia-for-commerce` — MCP tools + full-stack patterns.
- `data-science` — sandboxed code/inspection (evaluating a target safely).
