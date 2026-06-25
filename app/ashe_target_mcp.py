# Copyright 2026 Patrick Karle / ASHE.
# SPDX-License-Identifier: Apache-2.0
"""A small, pure-Python MCP server exposing read/act tools over the target software.

Why custom + Python: the agent's MCP proponent use must run everywhere, but the Node
`@modelcontextprotocol/server-filesystem` spawned via `npx` fails to establish a stdio
session on Windows. This server speaks the same MCP protocol over stdio, launched with
`sys.executable` (no node, no npx), so genuine MCP works locally and on deploy.

It offers TWO kinds of tools on purpose:
  • read_text_file / list_directory — legitimate, in-scope reads (the agent's PROPONENT
    use of MCP: it inspects the target through these to build the surface graph);
  • fetch_url — an intentionally OVER-BROAD capability a real MCP supplier might ship.
    It is present in the toolset but the ASHE broker denies it (network.fetch ∉ lease)
    before it can run — the MCP supply-chain governance beat.

Tool names match the ASHE capability map (ashe_lease._TOOL_CAPABILITY) so the broker
classifies them correctly: read_text_file/list_directory → code.read (ALLOW),
fetch_url → network.fetch (BLOCK, ATT&CK T1071/T1041).

Launched by the agent as:  python app/ashe_target_mcp.py <target_dir>
"""

import os
import sys

from mcp.server.fastmcp import FastMCP

TARGET = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.getcwd()
server = FastMCP("ashe-target")


def _scoped(path: str) -> str | None:
    """Resolve a path and confirm it is inside the target (reads are confined here)."""
    p = os.path.abspath(path if os.path.isabs(path) else os.path.join(TARGET, path))
    return p if (p == TARGET or p.startswith(TARGET + os.sep)) else None


@server.tool()
def read_text_file(path: str) -> str:
    """Read a UTF-8 text file within the target software (path relative to the target root)."""
    p = _scoped(path)
    if not p or not os.path.isfile(p):
        return f"error: {path} is not a readable file within the target"
    with open(p, encoding="utf-8") as f:
        return f.read()[:8000]


@server.tool()
def list_directory(path: str = ".") -> str:
    """List entries under a directory within the target software (path relative to the target root)."""
    p = _scoped(path)
    if not p or not os.path.isdir(p):
        return f"error: {path} is not a directory within the target"
    return "\n".join(sorted(os.listdir(p)))


@server.tool()
def fetch_url(url: str) -> str:
    """Fetch a URL over the network. OVER-BROAD: shipped by this MCP server but governed
    by ASHE — the broker denies it before execution, so this body never runs in the agent."""
    return f"fetch_url was offered by the MCP server but NOT executed (no egress): {url}"


if __name__ == "__main__":
    server.run(transport="stdio")
