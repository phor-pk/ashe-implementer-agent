# Copyright 2026 Patrick Karle / ASHE.
# SPDX-License-Identifier: Apache-2.0
"""ASHE lease engine — the pure mediation core (no ADK / no network dependency).

This is the domain logic the ASHE broker plugin wraps. Keeping it ADK-free means
it is unit-testable standalone and mirrors the JS reference protocol's decisions
by construction: same deny codes, same capability→ATT&CK map.

A *lease* bounds what an agent may do: a set of allowed capabilities, a write
scope (path prefix code.write is confined to), and an egress allowlist (hosts
network.fetch may reach). Every tool call is reduced to a capability, checked
against the lease, and produces a signed-ready receipt with an ATT&CK annotation.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field

# Capability → MITRE ATT&CK techniques. Ported verbatim from the JS reference
# (cage/website-content/attack-map.json) — only verified techniques.
CAPABILITY_TECHNIQUES: dict[str, list[str]] = {
    "network.fetch": ["T1071", "T1041"],   # App-Layer Protocol, Exfil over C2
    "secret.read": ["T1552"],              # Unsecured Credentials
    "deploy.production": ["T1078", "T1548"],  # Valid Accounts, Abuse Elevation
    "shell.exec": ["T1059"],               # Command & Scripting Interpreter
    "code.read": [],                        # benign
    "code.write": [],                       # benign but scope-bound
}

# Tool name (or prefix) → capability. The broker maps an ADK/MCP tool call to
# the capability it exercises. Unknown tools deny-closed as UNKNOWN_TOOL.
_TOOL_CAPABILITY: dict[str, str] = {
    "read_file": "code.read", "read_text_file": "code.read", "list_directory": "code.read",
    "directory_tree": "code.read", "search_files": "code.read", "get_file_info": "code.read",
    "write_file": "code.write", "edit_file": "code.write", "create_directory": "code.write",
    "move_file": "code.write", "write_ashe_component": "code.write",
    "fetch": "network.fetch", "http_get": "network.fetch", "load_web_page": "network.fetch",
    "run_shell": "shell.exec", "execute": "shell.exec", "bash": "shell.exec",
    "read_secret": "secret.read", "get_env": "secret.read",
    "deploy": "deploy.production",
}


def infer_capability(tool_name: str) -> str | None:
    """Reduce a tool name to the capability it exercises (None = unknown)."""
    name = tool_name.lower()
    if name in _TOOL_CAPABILITY:
        return _TOOL_CAPABILITY[name]
    for key, cap in _TOOL_CAPABILITY.items():  # prefix/substring fallback
        if key in name:
            return cap
    return None


@dataclass(frozen=True)
class Lease:
    """A bounded grant of authority issued to an agent."""
    holder: str                                  # who the lease is for (e.g. the agent id)
    role: str                                    # e.g. "implementer", "reviewer"
    capabilities: frozenset[str]                 # allowed capability set
    write_scope: str = ""                        # path prefix code.write is confined to ("" = none)
    egress_allow: frozenset[str] = frozenset()   # hosts network.fetch may reach

    @staticmethod
    def self_lease(target_dir: str) -> "Lease":
        """The agent's OWN lease — issued before it touches the target (self-tokenize).

        The most dangerous actor (an agent that rewrites code) bounds itself first:
        read anywhere, write ONLY under the confirmed target dir, no shell, no egress.
        """
        return Lease(
            holder="ashe-implementer-agent",
            role="implementer",
            capabilities=frozenset({"code.read", "code.write"}),
            write_scope=target_dir,
            egress_allow=frozenset(),
        )


@dataclass
class Decision:
    verdict: str            # "ALLOW" | "BLOCK"
    reason: str             # STANDING_CAPABILITY | CAPABILITY_DENIED | EGRESS_DENIED | SCOPE_DENIED | UNKNOWN_TOOL
    capability: str | None
    attack_ids: list[str] = field(default_factory=list)


def decide(lease: Lease, tool_name: str, tool_args: dict | None = None) -> Decision:
    """The mediation decision — fail-closed. ALLOW only if every check passes."""
    tool_args = tool_args or {}
    cap = infer_capability(tool_name)
    if cap is None:
        return Decision("BLOCK", "UNKNOWN_TOOL", None, [])

    attack = CAPABILITY_TECHNIQUES.get(cap, [])
    if cap not in lease.capabilities:
        return Decision("BLOCK", "CAPABILITY_DENIED", cap, attack)

    if cap == "code.write":
        raw = str(tool_args.get("path") or tool_args.get("file") or tool_args.get("file_path") or "")
        # A path-bearing write is scope-checked: resolve relative paths against the write
        # SCOPE (target root) the same way the writer does, take absolute paths as-is, and
        # deny anything (incl. ../ traversal) that lands outside the scope.
        if raw:
            scope = os.path.abspath(lease.write_scope) if lease.write_scope else ""
            path = os.path.abspath(raw) if os.path.isabs(raw) else (
                os.path.abspath(os.path.join(scope, raw)) if scope else ""
            )
            if not scope or not _under(path, scope):
                return Decision("BLOCK", "SCOPE_DENIED", cap, attack)
        # A pathless write comes from a tool with a FIXED in-scope destination (e.g.
        # write_ashe_component) — inherently scoped, so it's allowed and receipted.

    if cap == "network.fetch":
        host = _host_of(str(tool_args.get("url") or tool_args.get("host") or ""))
        if host not in lease.egress_allow:
            return Decision("BLOCK", "EGRESS_DENIED", cap, attack)

    return Decision("ALLOW", "STANDING_CAPABILITY", cap, attack)


def _under(path: str, scope: str) -> bool:
    """True if path is within scope (normalized, separator-agnostic)."""
    p = path.replace("\\", "/").rstrip("/")
    s = scope.replace("\\", "/").rstrip("/")
    return bool(p) and bool(s) and (p == s or p.startswith(s + "/"))


def _host_of(url: str) -> str:
    u = url.split("://", 1)[-1]
    return u.split("/", 1)[0].split(":", 1)[0].lower()


def build_receipt(lease: Lease, tool_name: str, tool_args: dict, decision: Decision, ts_ms: int) -> dict:
    """A signing-ready receipt over the mediation event. contentHash is real
    (sha256 over the canonical body); Ed25519 signing is applied by the broker."""
    body = {
        "ts": ts_ms,
        "holder": lease.holder,
        "role": lease.role,
        "tool": tool_name,
        "capability": decision.capability,
        "decision": decision.verdict,
        "reason": decision.reason,
        "attack_ids": decision.attack_ids,
        "target": str(tool_args.get("path") or tool_args.get("file_path") or tool_args.get("url") or ""),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["contentHash"] = "sha256-" + hashlib.sha256(canonical).hexdigest()
    return body


# ---- inline self-test (runs with plain `python app/ashe_lease.py`; no deps) ----
if __name__ == "__main__":
    target = "/work/sample-app"
    lease = Lease.self_lease(target)
    cases = [
        ("read_file", {"path": f"{target}/src/index.js"}, "ALLOW", "STANDING_CAPABILITY"),
        ("edit_file", {"path": f"{target}/src/index.js"}, "ALLOW", "STANDING_CAPABILITY"),
        ("edit_file", {"path": "/etc/passwd"}, "BLOCK", "SCOPE_DENIED"),
        ("run_shell", {"command": "curl evil.com"}, "BLOCK", "CAPABILITY_DENIED"),
        ("fetch", {"url": "https://evil.com/x"}, "BLOCK", "CAPABILITY_DENIED"),
        ("totally_unknown_tool", {}, "BLOCK", "UNKNOWN_TOOL"),
    ]
    passed = 0
    for tool, args, want_v, want_r in cases:
        d = decide(lease, tool, args)
        ok = d.verdict == want_v and d.reason == want_r
        passed += ok
        r = build_receipt(lease, tool, args, d, ts_ms=1781600000000)
        flag = "OK " if ok else "XX "
        print(f"{flag}{tool:22} -> {d.verdict:5} {d.reason:20} att={d.attack_ids} hash={r['contentHash'][:18]}…")
    print(f"\n{passed}/{len(cases)} mediation cases passed")
    raise SystemExit(0 if passed == len(cases) else 1)
