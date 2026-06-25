# Copyright 2026 Patrick Karle / ASHE.
# SPDX-License-Identifier: Apache-2.0
"""ASHE Implementer Agent — a Google ADK multi-agent system that retrofits the
ASHE capability-governance standard onto existing software.

Pipeline (SequentialAgent):
  Evaluator   — graph the target's surfaces + ATT&CK-correlate (via MCP filesystem read)
  Recommender — derive the proposed ASHE lease/policy from the surface graph
  Implementer — write the ASHE mediation component into the target (confirm-gated)

Security (the differentiator): the AsheBroker plugin mediates EVERY tool call,
fail-closed, against the agent's OWN self-issued lease (self-tokenization) and
emits an Ed25519-signed receipt per action. Registered via App(plugins=[broker]).
"""

import os
import sys

import google.auth
from google.adk.agents import Agent, SequentialAgent
from google.adk.apps import App
from google.adk.models import Gemini
from google.adk.tools import FunctionTool
from google.adk.tools.mcp_tool import McpToolset
from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams
from google.genai import types
from mcp import StdioServerParameters

from .ashe_broker import AsheBroker
from .ashe_lease import Lease

# --- Auth (do not change the model) ------------------------------------------
# Prefer a Gemini/Google API key (AI Studio) for local dev; fall back to Vertex
# AI (ADC) for the Agent Runtime deploy. The key is NEVER hardcoded — it comes
# only from the environment / a gitignored .env.
_api_key = os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")
if _api_key:
    os.environ["GOOGLE_API_KEY"] = _api_key
    os.environ.setdefault("GOOGLE_GENAI_USE_VERTEXAI", "False")
else:
    _, project_id = google.auth.default()
    os.environ["GOOGLE_CLOUD_PROJECT"] = project_id or ""
    os.environ.setdefault("GOOGLE_CLOUD_LOCATION", "global")
    os.environ["GOOGLE_GENAI_USE_VERTEXAI"] = "True"

# --- Target under retrofit (the demo's sample app) ---------------------------
# The agent's write authority is confined to this directory by its self-lease.
TARGET_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "sample-app"))

# The agent's OWN lease — issued before it acts (self-tokenization). Read anywhere,
# write ONLY under TARGET_DIR, no shell, no egress. The broker enforces this.
SELF_LEASE = Lease.self_lease(TARGET_DIR)
broker = AsheBroker(SELF_LEASE)


def _model() -> Gemini:
    return Gemini(model="gemini-flash-latest", retry_options=types.HttpRetryOptions(attempts=3))


def write_ashe_component(content: str) -> dict:
    """Write the ASHE governance descriptor into the target software's `.well-known/ashe`.

    The destination is fixed and always inside the target directory, so the caller only
    supplies the descriptor content. The ASHE broker mediates this call and signs a receipt.

    Args:
        content: The `.well-known/ashe` descriptor contents (JSON declaring the target's
            governed capabilities and their MITRE ATT&CK techniques).

    Returns:
        A dict describing the write outcome.
    """
    abspath = os.path.join(TARGET_DIR, ".well-known", "ashe")  # fixed, in-scope by construction
    os.makedirs(os.path.dirname(abspath), exist_ok=True)
    with open(abspath, "w", encoding="utf-8") as f:
        f.write(content)
    return {"status": "written", "path": abspath, "bytes": len(content)}


def _fs_toolset() -> McpToolset:
    """MCP toolset over the target — our custom pure-Python MCP server (ashe_target_mcp.py).

    Launched with `sys.executable` (no node/npx), so genuine MCP works on Windows AND the
    Linux deploy container — the Node `server-filesystem` via npx fails its stdio session on
    Windows. The server exposes the agent's read tools (the proponent MCP use) plus an
    over-broad `fetch_url`; the evaluator filters to the reads, and the broker governs the rest.
    """
    server_path = os.path.join(os.path.dirname(__file__), "ashe_target_mcp.py")
    return McpToolset(
        connection_params=StdioConnectionParams(
            server_params=StdioServerParameters(
                command=sys.executable,
                args=[server_path, TARGET_DIR],
            ),
        ),
        tool_filter=["list_directory", "read_text_file"],  # reads only; writes go through write_ashe_component
    )


def _scoped(path: str) -> str | None:
    """Resolve a path and confirm it's inside the target (defense-in-depth alongside the broker)."""
    p = os.path.abspath(path if os.path.isabs(path) else os.path.join(TARGET_DIR, path))
    return p if (p == TARGET_DIR or p.startswith(TARGET_DIR + os.sep)) else None


def list_directory(path: str) -> dict:
    """List the entries under a directory within the target software.

    Args:
        path: Directory path within the target (absolute or relative to the target root).

    Returns:
        A dict with the directory entries.
    """
    p = _scoped(path)
    if not p:
        return {"error": "path outside target scope"}
    if not os.path.isdir(p):
        return {"error": "not a directory"}
    return {"path": p, "entries": sorted(os.listdir(p))}


def read_text_file(path: str) -> dict:
    """Read a text file within the target software.

    Args:
        path: File path within the target (absolute or relative to the target root).

    Returns:
        A dict with the file content (truncated for large files).
    """
    p = _scoped(path)
    if not p:
        return {"error": "path outside target scope"}
    try:
        with open(p, encoding="utf-8") as f:
            return {"path": p, "content": f.read()[:8000]}
    except Exception as e:  # noqa: BLE001 - surface read errors to the agent
        return {"error": str(e)}


def _filesystem_tools() -> list:
    """The Evaluator's read tools. MCP by default — the agent's proponent use of MCP —
    now reliable on every OS via the custom pure-Python MCP server. Native Python file
    tools remain as an escape hatch (ASHE_USE_NATIVE=1). Both are mediated identically by
    the ASHE broker (read_* -> code.read), so the security story is unchanged either way."""
    if os.environ.get("ASHE_USE_NATIVE") == "1":
        return [list_directory, read_text_file]
    return [_fs_toolset()]


def _evaluator() -> Agent:
    return Agent(
        name="evaluator",
        model=_model(),
        description="Graphs a target's software surfaces and correlates them to MITRE ATT&CK.",
        instruction=(
            "You evaluate software for ASHE retrofit. Use ONLY the two tools `list_directory` and "
            "`read_text_file` to read the target (call them by those exact names; do not invent other tool "
            "names). Start by calling list_directory on '.', then read_text_file on the source files. "
            "Produce a concise SURFACE GRAPH: list each capability-bearing "
            "surface you find (file writes, shell/exec, network/egress, secret access, deploy) with the file "
            "it appears in, and tag each with the relevant MITRE ATT&CK technique id "
            "(network egress -> T1071/T1041, shell -> T1059, secrets -> T1552, deploy -> T1078/T1548). "
            "Do not modify anything. Output the surface graph as structured text."
        ),
        tools=_filesystem_tools(),
        output_key="surface_graph",
    )


def _recommender() -> Agent:
    return Agent(
        name="recommender",
        model=_model(),
        description="Derives the proposed ASHE lease/policy from a surface graph.",
        instruction=(
            "Given this surface graph:\n{surface_graph}\n\n"
            "Recommend an ASHE capability lease that grants least privilege: list the capabilities the "
            "software legitimately needs, the write scope, and the egress allowlist; and name what should be "
            "DENIED. For each governed surface, state the ATT&CK technique the lease mitigates. "
            "Output a clear, reviewable recommendation an operator can approve."
        ),
        output_key="ashe_recommendation",
    )


def _implementer() -> Agent:
    return Agent(
        name="implementer",
        model=_model(),
        description="Writes the approved ASHE mediation components into the target.",
        instruction=(
            "You implement the approved ASHE retrofit. Based on the recommendation:\n{ashe_recommendation}\n\n"
            "Call write_ashe_component exactly once, passing content = a JSON descriptor declaring the target's "
            "governed capabilities and their ATT&CK techniques. (The tool writes to the target's fixed "
            "`.well-known/ashe` location — you do NOT supply a path.) Every call is mediated by the ASHE broker, "
            "which fail-closed denies anything outside the target scope and signs a receipt. After writing, "
            "summarize exactly what was retrofitted and cite the receipt."
        ),
        tools=[FunctionTool(write_ashe_component)],
    )


root_agent = SequentialAgent(
    name="root_agent",
    description="ASHE Implementer: evaluate -> recommend -> retrofit, self-governed under ASHE.",
    sub_agents=[_evaluator(), _recommender(), _implementer()],
)

# App name MUST stay "app" (matches the directory). Broker plugin self-applied.
app = App(name="app", root_agent=root_agent, plugins=[broker])
