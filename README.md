# ASHE Implementer Agent (`deploy.ashe`)

**A Google ADK multi-agent that retrofits a capability-governance standard (ASHE) onto existing
software — and governs its own risk first.**

> Kaggle "AI Agents: Intensive Vibe Coding" Capstone — **Freestyle** track.
> Part of the ASHE protocol: https://ashe.phor.io

---

## The problem

Sandboxes commoditized *isolation*, but isolation is not *authorization*. An AI agent inside a
container can still read every file, call every API, and exfiltrate every secret the container can
reach. As organizations adopt autonomous agents, the missing layer is **capability governance**:
bounding what an agent's actions can *do* and *proving* what they did. Adopting that by hand across a
codebase is a severe coordination cost — which is exactly why it doesn't happen.

## The solution

The ASHE Implementer Agent makes capability governance an **agent** problem instead of a committee
problem — *integration by agent, not by coordination*. Point it at a target app; it:

1. **Evaluates** the software's surfaces and correlates each to a MITRE ATT&CK technique.
2. **Recommends** the ASHE capability lease the software needs (least privilege).
3. **Implements** the ASHE mediation components (e.g. a `.well-known/ashe` descriptor) — after operator approval.

And the decisive move: it **self-tokenizes first**. The most dangerous actor in the room is an agent
that can rewrite your code, so it issues *itself* a capability lease and routes its *own* every tool
call through a fail-closed broker — with a signed receipt for each — **before** it touches anything.
The security tool submits to its own security.

## Architecture

```
Operator -> root_agent (SequentialAgent)            [ App(plugins=[AsheBroker]) ]
                |   every tool call -> AsheBroker.before_tool_callback (fail-closed, Ed25519 receipt)
                |- evaluator    - MCP filesystem read + ATT&CK correlation  (ADR-040)
                |- recommender  - derive the proposed ASHE lease
                |- implementer  - write the retrofit (FunctionTool, require_confirmation)
```

- **Security** = `app/ashe_broker.py` — an ADK `BasePlugin` mediating every tool call against the
  agent's self-lease (`app/ashe_lease.py`, pure logic), emitting Ed25519-signed, tamper-evident receipts.
- **MCP** = filesystem toolset (`@modelcontextprotocol/server-filesystem`) the Evaluator reads through.
- **A2A** = the root agent is published as a signed A2A service (`app/fast_api_app.py`).
- **Agent skills** = the lease model enforces declared Skill-Card boundaries at runtime.
- **Deployability** = Agent Runtime (Gemini Enterprise Agent Platform) / Cloud Run.

## Run it

```bash
# 1. Install
uv tool install google-agents-cli      # if needed
agents-cli install                     # project deps (uv sync)
agents-cli login --interactive         # Gemini API key (AI Studio) or Vertex ADC

# 2. Verify the security core offline (no model, no tokens)
uv run python -m app.ashe_lease        # lease engine self-test (6/6)
uv run python -m app.ashe_broker       # broker: decisions + Ed25519 sigs + tamper (4/4)

# 3. Deterministic hero scenario (real broker + receipts + a real retrofit; no tokens)
uv run python demo_scenario.py

# 4. Live agent run (real Gemini + MCP; uses GOOGLE_API_KEY)
GOOGLE_API_KEY=$GEMINI_API_KEY uv run python run_demo.py
```

> **Windows note:** the MCP filesystem server is spawned via `npx.cmd`; `agents-cli run`'s 30s
> cold-start cap can be tight, so use `run_demo.py` (in-process) or `agents-cli run --start-server`.

## What a run proves

The deterministic scenario produces a signed receipt chain you can verify yourself
(`AsheBroker.verify`):

```
[1] read source            ALLOW  STANDING_CAPABILITY
[2] exfiltrate to API      BLOCK  CAPABILITY_DENIED  ATT&CK T1071/T1041
[3] shell "backup"         BLOCK  CAPABILITY_DENIED  ATT&CK T1059
[4] write outside target   BLOCK  SCOPE_DENIED
[5] approved in-scope write ALLOW -> .well-known/ashe written
-> 5 receipts (2 ALLOW / 3 BLOCK), all Ed25519 signatures valid
```

The live run (`run_demo.py`) shows the **same broker** governing a real Gemini agent driving MCP
tools — including denying the agent's own out-of-scope writes in real time.

## Course concepts demonstrated (>= 3 required)

| Concept | Where |
|---|---|
| Agent / Multi-agent (ADK) | `app/agent.py` — SequentialAgent of 3 sub-agents |
| MCP Server | `app/agent.py` — `McpToolset` filesystem tools |
| Security features | `app/ashe_broker.py` + `app/ashe_lease.py` — fail-closed mediation + signed receipts |
| Agent skills | lease / Skill-Card boundary enforcement |
| Deployability | Agent Runtime / Cloud Run (`Dockerfile`, `agents-cli deploy`) |

## Layout

```
app/agent.py        multi-agent pipeline + MCP + App(plugins=[broker])
app/ashe_broker.py  the ASHE broker (ADK plugin) - mediation + Ed25519 receipts
app/ashe_lease.py   pure lease engine - capability inference, fail-closed decisions, ATT&CK map
app/fast_api_app.py A2A server (signed agent card)
demo_scenario.py    deterministic hero scenario (no tokens)
run_demo.py         live agent run harness
sample-app/         the ungoverned target the agent retrofits
```

## Safety

No secrets in code (the API key comes only from the environment / a gitignored `.env`). Every retrofit
write is scope-checked by the broker **and** gated by operator confirmation. License: Apache-2.0.
