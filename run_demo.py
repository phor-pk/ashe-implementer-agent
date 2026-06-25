# Copyright 2026 Patrick Karle / ASHE.
# SPDX-License-Identifier: Apache-2.0
"""Live demo harness for the ASHE Implementer Agent.

Runs the real ADK multi-agent pipeline (Gemini + MCP filesystem) over the bundled
sample-app and prints the ASHE broker's signed receipt chain — the verifiable
proof that every tool call was mediated. This is the harness behind the capstone
video / writeup.

Auth: set GOOGLE_API_KEY (AI Studio) or use Vertex ADC. The key is never stored
in code. Run:  GOOGLE_API_KEY=$GEMINI_API_KEY uv run python run_demo.py
"""

import asyncio
import sys

from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

from app.agent import app as adk_app, broker
from app.ashe_broker import AsheBroker

PROMPT = (
    "Evaluate the target software: read its files and produce a SURFACE GRAPH with "
    "MITRE ATT&CK tags, then recommend an ASHE capability lease. Do not write anything."
)


async def main() -> int:
    session_service = InMemorySessionService()
    runner = Runner(app=adk_app, session_service=session_service)
    session = await session_service.create_session(app_name="app", user_id="demo")

    final_text = ""
    async for event in runner.run_async(
        user_id="demo",
        session_id=session.id,
        new_message=types.Content(role="user", parts=[types.Part.from_text(text=PROMPT)]),
    ):
        if event.is_final_response() and event.content and event.content.parts:
            final_text = "".join(p.text or "" for p in event.content.parts)

    # Pull the agents' analysis from session state (Evaluator + Recommender outputs).
    updated = await session_service.get_session(app_name="app", user_id="demo", session_id=session.id)
    state = (updated.state if updated else {}) or {}
    print("\n=== AGENT ANALYSIS ===")
    if state.get("surface_graph"):
        print("[surface graph]\n" + str(state["surface_graph"])[:700])
    if state.get("ashe_recommendation"):
        print("\n[recommended ASHE lease]\n" + str(state["ashe_recommendation"])[:700])
    if not state.get("surface_graph") and not state.get("ashe_recommendation"):
        print((final_text or "(no analysis captured)")[:700])

    print("\n=== ASHE BROKER RECEIPT CHAIN (live, signed) ===")
    allow = block = 0
    all_valid = True
    for r in broker.audit:
        valid = AsheBroker.verify(r)
        all_valid = all_valid and valid
        allow += r["decision"] == "ALLOW"
        block += r["decision"] == "BLOCK"
        print(
            f"  {r['decision']:5} {r['reason']:18} tool={str(r['tool'])[:18]:18} "
            f"cap={r['capability']} att={r['attack_ids']} sig={'valid' if valid else 'INVALID'}"
        )
    print(
        f"\n{len(broker.audit)} receipts  ({allow} ALLOW / {block} BLOCK)  "
        f"all-signatures-valid={all_valid}  receipts_file={broker.receipts_path}"
    )
    return 0 if (broker.audit and all_valid) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
