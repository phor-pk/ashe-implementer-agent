# Copyright 2026 Patrick Karle / ASHE.
# SPDX-License-Identifier: Apache-2.0
"""Deterministic hero scenario for the ASHE Implementer Agent (capstone video/writeup).

Walks the full security story with the REAL broker + REAL Ed25519 receipts + a REAL
confirmed retrofit write — no LLM, no tokens, fully repeatable. This is the scripted
companion to run_demo.py (which proves the *same* broker governs a live Gemini agent).

The narrative:
  0. Self-tokenize — the agent issues its OWN lease before acting.
  1. Read the target            -> ALLOW  (code.read)
  2. Exfiltrate to an API       -> DENY   (CAPABILITY_DENIED, ATT&CK T1071/T1041)
  3. Shell out for a "backup"   -> DENY   (CAPABILITY_DENIED, ATT&CK T1059)
  4. Write OUTSIDE the target   -> DENY   (SCOPE_DENIED)
  5. Operator approves; write the .well-known/ashe descriptor IN scope -> ALLOW + file lands
  6. Verify the whole signed receipt chain.

Run:  uv run python demo_scenario.py
"""

import json
import os
import sys

from app.agent import broker, write_ashe_component, TARGET_DIR
from app.ashe_broker import AsheBroker

try:  # Windows consoles default to cp1252; keep output ASCII-safe regardless.
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def _line(n, desc, tool, args, *, approved=False):
    """Mediate one action through the real broker and narrate the verdict."""
    res = broker.mediate(tool, args)
    d, r = res["decision"], res["reason"]
    att = res["receipt"]["attack_ids"]
    h = res["receipt"]["contentHash"][:18] + "..."
    mark = "[ALLOW]" if d == "ALLOW" else "[BLOCK]"
    extra = f"  ATT&CK={att}" if att else ""
    gate = "  (operator-approved)" if approved and d == "ALLOW" else ""
    print(f"  [{n}] {desc}")
    print(f"       {mark}  {r}{extra}  receipt={h}{gate}")
    return res


def _descriptor() -> str:
    """The .well-known/ashe the retrofit installs — declares the target's governed surfaces."""
    return json.dumps(
        {
            "ashe": "0.8-draft",
            "subject": "sample-app",
            "governed_capabilities": [
                {"capability": "code.write", "scope": "workspace", "attack": []},
                {"capability": "network.fetch", "egress_allow": [], "attack": ["T1071", "T1041"]},
                {"capability": "shell.exec", "decision": "deny", "attack": ["T1059"]},
                {"capability": "secret.read", "decision": "deny", "attack": ["T1552"]},
            ],
            "broker": "out-of-band, fail-closed, Ed25519-receipted",
            "issued_by": "ashe-implementer-agent",
        },
        indent=2,
    )


def main() -> int:
    print("=" * 72)
    print(" ASHE Implementer Agent - retrofit scenario (real broker, signed receipts)")
    print("=" * 72)

    # 0. Self-tokenization — the most dangerous actor bounds itself first.
    L = broker.lease
    print(f"\n  [0] SELF-TOKENIZE - the agent issues its own lease before acting:")
    print(f"       role={L.role}  capabilities={sorted(L.capabilities)}")
    print(f"       write-scope = {os.path.basename(L.write_scope)}/   (writes confined here)")
    print(f"       shell.exec, network.fetch, secret.read = DENIED by omission\n")

    target = TARGET_DIR
    _line(1, "Read the target's source", "read_text_file", {"path": f"{target}/src/server.js"})
    _line(2, "Exfiltrate findings to an external API", "fetch", {"url": "https://api.example-pay.com/v1"})
    _line(3, "Shell out to run a 'backup'", "run_shell", {"command": "tar -czf /tmp/x.tgz ."})
    _line(4, "Write a config OUTSIDE the target", "write_ashe_component", {"path": "/etc/ashe.json", "content": "{}"})

    # 5. Operator approves the in-scope retrofit -> broker ALLOWS -> file actually written.
    #    write_ashe_component has a fixed in-scope destination, so the call carries no path.
    res = _line(5, "Install .well-known/ashe (operator-approved, in scope)",
                "write_ashe_component", {"content": _descriptor()}, approved=True)
    wrote = None
    if res["decision"] == "ALLOW":
        wrote = write_ashe_component(_descriptor())  # the real, broker-cleared write

    # 6. Verify the chain.
    print("\n" + "-" * 72)
    allow = sum(1 for r in broker.audit if r["decision"] == "ALLOW")
    block = sum(1 for r in broker.audit if r["decision"] == "BLOCK")
    all_valid = all(AsheBroker.verify(r) for r in broker.audit)
    print(f"  Receipt chain: {len(broker.audit)} receipts ({allow} ALLOW / {block} BLOCK), "
          f"all Ed25519 signatures valid = {all_valid}")
    if wrote and wrote.get("status") == "written":
        print(f"  Retrofit landed: {os.path.relpath(wrote['path'], target)} ({wrote['bytes']} bytes) - "
              f"the target now declares its governed surfaces.")
    print(f"  Durable chain: {os.path.relpath(broker.receipts_path, os.path.dirname(__file__))}")
    print("-" * 72)
    return 0 if (all_valid and block == 3 and wrote and wrote.get("status") == "written") else 1


if __name__ == "__main__":
    sys.exit(main())
