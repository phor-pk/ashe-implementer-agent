# ASHE Implementer Agent — Architecture (capstone media)

First media artifact for the capstone: the diagrams the 5-min video and the writeup are built
around. Mermaid renders natively on GitHub and in the Kaggle writeup. These are the structural
spine; polished motion/visuals (Claude-design pass) ride on top of these same shapes.

---

## 1. The agent + the broker (the core)

Every tool call the agent makes is mediated, fail-closed, against the agent's *own* self-issued
lease, and emits a signed receipt. The most dangerous actor bounds itself first.

```mermaid
flowchart TB
  OP([Operator / requester]) -->|"task (A2A or local)"| ROOT

  subgraph AGENT["ASHE Implementer Agent — ADK SequentialAgent"]
    direction TB
    ROOT[root_agent] --> EV[Evaluator<br/>surface-graph + ATT&CK]
    EV --> RE[Recommender<br/>least-privilege lease]
    RE --> IM[Implementer<br/>write .well-known/ashe]
  end

  LEASE[("Self-issued lease (PCT)<br/>code.read, code.write@scope<br/>deny: fetch / shell / secret")]

  EV -. "tool call" .-> BK
  IM -. "tool call" .-> BK
  BK{{"ASHE Broker<br/>before_tool_callback · fail-closed"}}
  LEASE --> BK

  BK -->|ALLOW| TOOLS["MCP read tools · in-scope write"]
  BK -->|DENY| BLK["blocked<br/>CAPABILITY / SCOPE / EGRESS / UNKNOWN"]
  BK --> RCPT[("Ed25519 receipt<br/>signed over JCS · tamper-evident")]
```

---

## 2. One broker, two actors (probe + agent)

The same broker, lease, and signing key govern both an unpredictable human (the live probe) and
the autonomous agent — proof the control is indifferent to *who* acts.

```mermaid
flowchart LR
  H([Human / viewer]) -->|"any tool call (typed)"| BK
  A([ADK agent]) -->|"real tool calls"| BK
  BK{{ASHE Broker<br/>one lease · one key}}
  BK --> R[("fresh signed receipt<br/>per action")]
  R --> V["in-browser verify<br/>Ed25519 + SHA-256"]
```

---

## 3. Skill Cards — least privilege per skill

A skill runs under a signed card *tighter* than the agent's lease; exceeding it is denied even
when the agent itself holds the capability (the Snyk "ToxicSkills" answer).

```mermaid
flowchart TB
  SK[Skill: attack-surface-mapper<br/>card: code.read] --> D{within card?}
  PZ[Poisoned skill<br/>card: code.read<br/>tries: secret.read, fetch] --> D
  D -->|yes| OK[ALLOW · receipted]
  D -->|"no → SKILL_BOUNDARY_EXCEEDED"| NO[DENY · receipted · ATT&CK]
```

---

## 4. ASHE × the Google 2026 stack (composition)

ASHE is the runtime governance + accountability layer that composes and generalizes the
published standards — discovery, identity, authorization, accountability.

```mermaid
flowchart LR
  ARD["Discovery<br/>ARD ai-catalog.json<br/>(/.well-known)"] -->
  CARD["Identity<br/>A2A v1.0 signed AgentCard<br/>(JWS/JCS)"] -->
  LEASE["Authorization<br/>ASHE lease / PCT<br/>= AP2 Intent Mandate, generalized"] -->
  RCPT["Accountability<br/>ASHE receipts<br/>(the layer the others lack)"]
```

---

## 5. Self-application — ashe.phor.io governs itself

The domain publishes the same discovery surfaces it asks others to publish — dogfooded, signed,
verifiable by any agent.

```mermaid
flowchart TB
  AGT([any agent]) -->|GET| WK["/.well-known/ashe<br/>application/json · Ed25519-signed"]
  WK --> CAT["/ai-catalog.json (ARD)"]
  CAT --> A2A["/.well-known/agent-card.json<br/>(A2A, JWS)"]
  A2A --> DEMO["ashe.phor.io/demo<br/>live broker · browser-verified receipts"]
```

---

### Video spine (from these diagrams)
1. **Problem** — agents exercise capabilities; some are irreversible (diagram 1 ground).
2. **The broker** — fail-closed mediation + signed receipts (diagram 1).
3. **Live proof** — probe an attack on ashe.phor.io/demo, verify the receipt in-browser (diagram 2).
4. **The agent** — run it; watch it self-govern and retrofit (diagram 1 pipeline).
5. **Skills / supply chain** — poisoned skill denied (diagram 3).
6. **Standards fit** — composes the Google 2026 stack; self-applied (diagrams 4–5).
