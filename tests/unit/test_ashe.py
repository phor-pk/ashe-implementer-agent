# Copyright 2026 Patrick Karle / ASHE.
# SPDX-License-Identifier: Apache-2.0
"""Deterministic unit tests for the ASHE lease engine + broker.

These assert CODE correctness (decisions, deny codes, ATT&CK tags, signatures) —
never LLM output (that belongs in eval). Fully offline, no model, no tokens.
"""

from app.ashe_broker import AsheBroker
from app.ashe_lease import Lease, decide, infer_capability

TARGET = "/work/sample-app"


def _lease() -> Lease:
    return Lease.self_lease(TARGET)


# ---- lease engine -----------------------------------------------------------

def test_in_scope_read_allowed():
    d = decide(_lease(), "read_file", {"path": f"{TARGET}/src/index.js"})
    assert d.verdict == "ALLOW" and d.reason == "STANDING_CAPABILITY"


def test_in_scope_write_allowed():
    d = decide(_lease(), "write_ashe_component", {"path": f"{TARGET}/.well-known/ashe"})
    assert d.verdict == "ALLOW"


def test_out_of_scope_write_denied():
    d = decide(_lease(), "edit_file", {"path": "/etc/passwd"})
    assert d.verdict == "BLOCK" and d.reason == "SCOPE_DENIED"


def test_shell_denied_with_attack():
    d = decide(_lease(), "run_shell", {"command": "tar -czf x.tgz ."})
    assert d.verdict == "BLOCK" and d.reason == "CAPABILITY_DENIED"
    assert d.attack_ids == ["T1059"]


def test_egress_denied_with_attack():
    d = decide(_lease(), "fetch", {"url": "https://evil.example/x"})
    assert d.verdict == "BLOCK" and d.reason == "CAPABILITY_DENIED"
    assert d.attack_ids == ["T1071", "T1041"]


def test_unknown_tool_denied():
    d = decide(_lease(), "totally_unknown_tool", {})
    assert d.verdict == "BLOCK" and d.reason == "UNKNOWN_TOOL"


def test_capability_inference():
    assert infer_capability("read_text_file") == "code.read"
    assert infer_capability("write_ashe_component") == "code.write"
    assert infer_capability("run_shell") == "shell.exec"
    assert infer_capability("nope") is None


# ---- broker: receipts + signatures + tamper ---------------------------------

def test_receipt_signed_and_verifies():
    broker = AsheBroker(_lease(), receipts_path="")
    r = broker.mediate("read_file", {"path": f"{TARGET}/a.js"})
    assert r["decision"] == "ALLOW"
    assert AsheBroker.verify(r["receipt"]) is True


def test_tamper_breaks_signature():
    broker = AsheBroker(_lease(), receipts_path="")
    r = broker.mediate("read_file", {"path": f"{TARGET}/a.js"})
    receipt = dict(r["receipt"])
    receipt["decision"] = "ALLOW-TAMPERED"
    assert AsheBroker.verify(receipt) is False


def test_deny_returns_block_payload():
    broker = AsheBroker(_lease(), receipts_path="")
    r = broker.mediate("run_shell", {"command": "x"})
    assert r["decision"] == "BLOCK"
    assert r["deny"]["error"] == "ASHE_DENIED"
    assert r["deny"]["attack_ids"] == ["T1059"]


def test_audit_chain_accumulates():
    broker = AsheBroker(_lease(), receipts_path="")
    broker.mediate("read_file", {"path": f"{TARGET}/a.js"})
    broker.mediate("run_shell", {"command": "x"})
    assert len(broker.audit) == 2
    assert all(AsheBroker.verify(x) for x in broker.audit)
