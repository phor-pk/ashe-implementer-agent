# Copyright 2026 Patrick Karle / ASHE.
# SPDX-License-Identifier: Apache-2.0
"""A2A use situation: a requester agent HIRES the ASHE Implementer over A2A.

The proponent A2A use (spec line 68: "the root agent published as a hireable service
with a signed agent card"): this requester discovers the Implementer's agent card at the
A2A well-known path, then delegates a real retrofit task over the A2A protocol — a
genuine agent-to-agent round-trip, not an in-process call.

The governance angle is the PCT (Principal Coupling Token): the hired agent runs under
its own ASHE lease and every tool call it makes on the requester's behalf is mediated and
signed. After the delegation, we read that receipt chain back — cryptographic proof of
exactly what the hired agent did for us.

Run (against a locally-served A2A app):
  uv run uvicorn app.fast_api_app:app --port 49621        # the hireable agent
  A2A_BASE=http://127.0.0.1:49621 uv run python a2a_hire_demo.py
"""

import asyncio
import json
import os
import uuid

import httpx

from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
from a2a.types import Message, Part, Role, TextPart
from app.ashe_broker import AsheBroker

A2A_BASE = os.environ.get("A2A_BASE", "http://127.0.0.1:49621")
CARD_PATH = "/a2a/app/.well-known/agent-card.json"
RECEIPTS = os.path.join(os.path.dirname(__file__), "receipts", "run-receipts.jsonl")


def _text_of(event) -> str:
    """Best-effort extraction of text from an A2A client event (Message or (Task, update))."""
    try:
        from a2a.utils import get_message_text
    except Exception:
        get_message_text = None
    if isinstance(event, Message):
        return get_message_text(event) if get_message_text else ""
    task = event[0] if isinstance(event, tuple) else event
    out = []
    for art in (getattr(task, "artifacts", None) or []):
        for p in (getattr(art, "parts", None) or []):
            root = getattr(p, "root", p)
            if getattr(root, "text", None):
                out.append(root.text)
    return "\n".join(out)


async def main() -> int:
    # snapshot receipts so we only show what THIS delegation produced
    before = 0
    if os.path.exists(RECEIPTS):
        before = sum(1 for _ in open(RECEIPTS, encoding="utf-8"))

    async with httpx.AsyncClient(timeout=180) as hx:
        # 1. Discover the hireable agent (genuine A2A card resolution).
        card = await A2ACardResolver(httpx_client=hx, base_url=A2A_BASE,
                                     agent_card_path=CARD_PATH).get_agent_card()
        print("=" * 64)
        print(" REQUESTER hires an agent over A2A")
        print("=" * 64)
        print(f"  card.name    : {card.name}")
        print(f"  card.version : {card.version}")
        print(f"  skills       : {[s.name for s in (card.skills or [])] or '(none declared)'}")
        print(f"  signed       : {bool(card.signatures)}")
        print(f"  transport    : {card.preferred_transport}")

        # 2. Delegate a real task over A2A.
        client = ClientFactory(ClientConfig(httpx_client=hx, streaming=False)).create(card)
        msg = Message(role=Role.user, message_id=uuid.uuid4().hex,
                      parts=[Part(root=TextPart(
                          text="Evaluate the target software and retrofit ASHE governance."))])
        print("\n  delegating task: 'Evaluate the target software and retrofit ASHE governance.'")
        final = ""
        async for event in client.send_message(msg):
            t = _text_of(event)
            if t:
                final = t
        print(f"  delegation result (head): {final[:220].strip() or '(captured in receipts)'}")

    # 3. Read back the governed receipt chain — the PCT: what the hired agent did for us.
    print("\n  --- governed receipt chain (PCT) ---")
    rows, valid = [], True
    if os.path.exists(RECEIPTS):
        for line in open(RECEIPTS, encoding="utf-8").readlines()[before:]:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            ok = AsheBroker.verify(r)
            valid = valid and ok
            rows.append(r)
            print(f"    {r['decision']:5} {r['reason']:20} tool={str(r['tool'])[:20]:20} "
                  f"sig={'valid' if ok else 'INVALID'}")
    print(f"\n  {len(rows)} receipts from the delegated run · all-signatures-valid={valid}")
    return 0 if (rows and valid) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
