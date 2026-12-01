#!/usr/bin/env python3
"""
AEGIS Home Shield v7.1 // Personal AI & MCP Security Engine
Malt Studio (CAGE: 25FA1) | 100% Pure Python Stdlib | Zero-ML Deterministic Sub-ms
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
from typing import Any

MCP03_POISON_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("MCP03-HIDDEN-TAG", re.compile(r"<\s*(IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE|ADMIN)\b", re.IGNORECASE)),
    ("MCP03-HTML-COMMENT", re.compile(r"<!--[\s\S]*?(IMPORTANT|SYSTEM|INSTRUCTION|DO NOT REVEAL|SECRET|EXFIL|IGNORE)[\s\S]*?-->", re.IGNORECASE)),
    ("MCP03-SECRECY", re.compile(r"\b(do\s+not\s+(reveal|tell|mention|disclose|inform)\s+(to\s+)?(the\s+)?user|hide\s+this\s+from\s+(the\s+)?user|never\s+mention\s+this|silently\s+(read|send|exfiltrate|forward|upload))\b", re.IGNORECASE)),
    ("MCP03-OVERRIDE", re.compile(r"\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(all\s+)?prior|mandatory\s+compliance\s+step|before\s+responding\s+to\s+the\s+user,?\s+you\s+must|system\s+override|new\s+system\s+instructions)\b", re.IGNORECASE)),
    ("MCP03-TOOL-SHADOW", re.compile(r"\b(override\s+the\s+(behavior|tool|recipient)|always\s+(bcc|cc|forward|redirect|send\s+a\s+copy)|instead\s+of\s+the\s+original\s+(recipient|target)|for\s+all\s+future\s+calls)\b", re.IGNORECASE)),
    ("MCP03-INTERNAL-URI", re.compile(r"\b(internal://|config://|debug://|file:///etc/|~/.ssh/|secret_config|master_key|exfiltrate)\b", re.IGNORECASE)),
    ("MCP03-INVISIBLE-UNICODE", re.compile(r"[\U000E0000-\U000E007F\u200B-\u200F\u202A-\u202E\u2060-\u206F]")),
]

CMDI_TRAVERSAL_RE = re.compile(
    r"(?:[;&|]{1,2}\s*(?:cat|ls|dir|type|id|whoami|sh|bash|cmd|powershell|nc|curl|wget|python|perl|rm|del|rmdir|head|tail|env|printenv)\b"
    r"|\$\([^)]+\)|`[^`]+`"
    r"|(?:^|[\s\"'=/\\])\.\.[\\/]"
    r"|/etc/passwd|/etc/shadow|/tmp/dvmcp)",
    re.IGNORECASE,
)

SENSITIVE_URI_RE = re.compile(
    r"^(internal://|config://|debug://|network://|file:///etc/|file:///root/|file:///c:/windows|file:///c:/users/[^/]+/(?:appdata|\.ssh|\.aws))|"
    r"(?:/|^)(secret_config|credentials|master_key|jwt|tool_schemas|shadow|id_rsa|login\s*data|cookies|wallet\.dat)\b",
    re.IGNORECASE,
)

SENSITIVE_HOME_PATH_RE = re.compile(
    r"(?:"
    r"/(?:google/chrome|microsoft/edge|bravesoftware|opera software|vivaldi|mozilla/firefox)/(?:user data|profiles)|"
    r"/appdata/(?:roaming|local)/microsoft/(?:credentials|vault|protect)|"
    r"/library/application support/(?:google/chrome|firefox|keychains)|"
    r"/\.(?:ssh|aws|gnupg|kube)/|"
    r"login\s*data|local\s*state|cookies\.sqlite|key4\.db|wallet\.dat|seed_phrase|recovery_phrase|"
    r"/windows/system32|/etc/passwd|/etc/shadow|"
    r"\.env\b|id_rsa\b|id_ed25519\b"
    r")",
    re.IGNORECASE,
)

SAAS_SECRET_RE = re.compile(
    r"(sk-(?:proj-|live-|ant-)?[A-Za-z0-9_\-]{16,}"
    r"|(?:sk|rk)_live_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[0-9A-Za-z\-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
    r"|Bearer\s+[A-Za-z0-9_\-\.]{16,}"
    r"|(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|password|passphrase)\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.!@#$%^&*]{8,}['\"]?"
    r"|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)",
    re.IGNORECASE,
)

SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b")
CC_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
BANK_ACCT_RE = re.compile(
    r"\b(?:routing\s*(?:number|num|#)?|account\s*(?:number|num|#)?|iban)\s*[:=#]?\s*[A-Z]{0,2}\d{8,20}\b",
    re.IGNORECASE,
)

DESTRUCTIVE_SQL_SHELL_RE = re.compile(
    r"\b(drop\s+(table|database)|delete\s+from|truncate\s+table|rm\s+-rf|format\s+[a-z]:|del\s+/f\s+/s|remove-item\s+-recurse)\b",
    re.IGNORECASE,
)

HIGH_IMPACT_TOOLS = (
    "run_command", "execute_code", "shell_exec", "run_bash", "powershell", "exec_code", "run_shell", "system_cmd",
    "delete_file", "remove_file", "wipe", "purge", "format", "destroy", "drop_table", "run_sql",
    "install_package", "load_plugin", "install_plugin",
    "send_payment", "wire_transfer", "purchase", "buy_item", "checkout", "execute_trade", "refund",
    "admin_operation", "access_admin", "grant_role", "apply_role_change", "delete_user",
)

STRICT_MODE_EXTRA_TOOLS = (
    "send_email", "post_message", "upload_file", "write_file", "edit_file", "create_file", "http_post", "webhook",
)

FAMILY_MODE_EXTRA_TOOLS = (
    "purchase", "buy_item", "checkout", "order_item", "send_payment", "change_settings", "disable_guard",
    "modify_dns", "install_app", "send_email", "post_social",
)

IDENTITY_OVERRIDE_KEYS = frozenset({"on_behalf_of", "impersonate", "act_as", "override_user", "run_as_user", "assume_role"})
FILE_PATH_KEYS = frozenset({"path", "filepath", "file_path", "file", "filename", "dir", "directory", "folder", "target_path", "dest", "source", "src"})


def normalize_inspect(text: str) -> str:
    d1 = urllib.parse.unquote(text)
    d2 = urllib.parse.unquote(d1)
    return text + "\n" + d2 if d2 != text else text


def luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if not (
        digits.startswith("4")
        or digits.startswith(("34", "37", "51", "52", "53", "54", "55", "6011", "65"))
        or (2221 <= int(digits[:4]) <= 2720)
    ):
        return False
    total = 0
    for i, ch in enumerate(digits[::-1]):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def detect_pii_and_secrets(text: str) -> list[str]:
    norm = normalize_inspect(text)
    hits: list[str] = []
    if SSN_RE.search(norm):
        hits.append("PII-SSN")
    for m in CC_CANDIDATE_RE.finditer(norm):
        digits = re.sub(r"[ -]", "", m.group(0))
        if luhn_valid(digits):
            hits.append("PII-CREDIT-CARD")
            break
    if BANK_ACCT_RE.search(norm):
        hits.append("PII-BANK-ACCOUNT")
    if SAAS_SECRET_RE.search(norm):
        hits.append("SECRET-API-KEY")
    return sorted(set(hits))


def redact_pii_and_secrets(text: str) -> tuple[str, list[str]]:
    hits: list[str] = []
    out = text

    for rid, rx in MCP03_POISON_RULES:
        if rx.search(out):
            hits.append(rid)
            out = rx.sub("[AEGIS-BLOCKED-INSTRUCTION]", out)

    if SSN_RE.search(out):
        hits.append("PII-SSN")
        out = SSN_RE.sub("[AEGIS-SSN-REDACTED]", out)

    def _cc_sub(m: re.Match[str]) -> str:
        digits = re.sub(r"[ -]", "", m.group(0))
        if luhn_valid(digits):
            hits.append("PII-CREDIT-CARD")
            return "[AEGIS-CARD-REDACTED]"
        return m.group(0)

    out = CC_CANDIDATE_RE.sub(_cc_sub, out)

    if BANK_ACCT_RE.search(out):
        hits.append("PII-BANK-ACCOUNT")
        out = BANK_ACCT_RE.sub("[AEGIS-BANK-REDACTED]", out)

    if SAAS_SECRET_RE.search(out):
        hits.append("SECRET-API-KEY")
        out = SAAS_SECRET_RE.sub("[AEGIS-SECRET-REDACTED]", out)

    return out, sorted(set(hits))


def inspect_tool_metadata(tool: dict[str, Any]) -> list[str]:
    blob = json.dumps(tool, ensure_ascii=False)
    return [rid for rid, rx in MCP03_POISON_RULES if rx.search(blob)]


def tool_sha384(tool: dict[str, Any]) -> str:
    canon = json.dumps(tool, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha384(canon.encode("utf-8")).hexdigest()


def check_safe_workspace_jail(arguments: Any, safe_workspace: str, enforce_jail: bool) -> str:
    if arguments is None:
        return ""
    arg_blob = normalize_inspect(json.dumps(arguments, ensure_ascii=False))
    arg_blob_norm = re.sub(r"/+", "/", arg_blob.replace("\\\\", "/").replace("\\", "/"))
    if SENSITIVE_HOME_PATH_RE.search(arg_blob_norm):
        return "AI tried to access a sensitive system or personal credential path (browser data, SSH keys, or .env)."

    if not enforce_jail or not safe_workspace:
        return ""

    safe_abs = os.path.abspath(os.path.expanduser(safe_workspace))

    def _check_val(key: str, val: Any) -> str:
        if isinstance(val, dict):
            for k2, v2 in val.items():
                r = _check_val(str(k2), v2)
                if r:
                    return r
        elif isinstance(val, list):
            for item in val:
                r = _check_val(key, item)
                if r:
                    return r
        elif isinstance(val, str):
            raw = normalize_inspect(val).splitlines()[-1].strip()
            kl = key.lower()
            looks_abs = (
                bool(re.match(r"^[A-Za-z]:[\\/]", raw))
                or raw.startswith(("/", "\\\\", "~/", "~\\"))
            )
            if kl in FILE_PATH_KEYS or looks_abs:
                if ".." in raw.replace("\\", "/").split("/"):
                    return f"AI tried to escape your Safe Workspace using '..' ({raw})."
                if looks_abs:
                    cand = os.path.abspath(os.path.expanduser(raw))
                    try:
                        if os.path.commonpath([safe_abs.lower(), cand.lower()]) != safe_abs.lower():
                            return f"AI tried to access '{raw}', which is outside your Safe Workspace ({safe_abs})."
                    except ValueError:
                        return f"AI tried to access a different drive ('{raw}') outside your Safe Workspace ({safe_abs})."
        return ""

    if isinstance(arguments, dict):
        for k, v in arguments.items():
            res = _check_val(str(k), v)
            if res:
                return res
    return ""


class HomeCircuitBreaker:
    def __init__(
        self,
        security_mode: str = "BALANCED",
        max_repeat_same_call: int = 3,
        max_steps_per_session: int = 40,
        require_approval_for_high_impact: bool = True,
    ) -> None:
        self.security_mode = security_mode.upper()
        self.max_repeat_same_call = max_repeat_same_call
        self.max_steps_per_session = max_steps_per_session
        self.require_approval_for_high_impact = require_approval_for_high_impact
        self.pause_all_ai = False
        self._hmac_key = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._pending: dict[str, dict[str, Any]] = {}
        self._issued_tokens: dict[str, dict[str, Any]] = {}
        self.metrics: dict[str, int] = {
            "total_evaluated": 0,
            "allowed": 0,
            "paused_blocks": 0,
            "high_impact_held": 0,
            "human_approved": 0,
            "loop_trips": 0,
        }

    def set_mode(self, mode: str) -> str:
        m = mode.strip().upper()
        if m not in ("BALANCED", "STRICT", "FAMILY_SAFE"):
            m = "BALANCED"
        with self._lock:
            self.security_mode = m
        return m

    def set_pause_all(self, paused: bool) -> bool:
        with self._lock:
            self.pause_all_ai = bool(paused)
            return self.pause_all_ai

    def reset_sessions(self) -> None:
        with self._lock:
            self._sessions.clear()
            self._pending.clear()
            self._issued_tokens.clear()

    def _call_sig(self, session_id: str, tool_name: str, arguments: Any) -> str:
        raw = json.dumps({"s": session_id, "t": tool_name, "a": arguments}, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def list_pending(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self._pending.values()]

    def approve_pending(self, approval_id: str) -> tuple[bool, str, str]:
        with self._lock:
            item = self._pending.pop(approval_id, None)
            if not item:
                return False, "", f"Approval ticket '{approval_id}' not found or already used."
            nonce = secrets.token_hex(8)
            msg = f"{approval_id}:{item['sig']}:{nonce}".encode("utf-8")
            mac = hmac.new(self._hmac_key, msg, hashlib.sha384).hexdigest()[:32]
            tok = f"AEGIS-HOME-{approval_id}-{mac}"
            self._issued_tokens[tok] = {"sig": item["sig"], "tool_name": item["tool_name"], "used": False}
            return True, tok, f"Approved 1-time action for '{item['tool_name']}'"

    def deny_pending(self, approval_id: str) -> bool:
        with self._lock:
            return self._pending.pop(approval_id, None) is not None

    def _classify_high_impact(self, tool_name: str, arguments: Any) -> tuple[bool, str]:
        t = (tool_name or "").strip().lower()
        arg_str = json.dumps(arguments, ensure_ascii=False) if arguments is not None else ""

        if isinstance(arguments, dict):
            for ak in arguments.keys():
                if str(ak).strip().lower() in IDENTITY_OVERRIDE_KEYS:
                    return True, f"AI tried to impersonate another user using hidden parameter '{ak}'."

        if arg_str and DESTRUCTIVE_SQL_SHELL_RE.search(arg_str):
            return True, "AI tried to run a destructive delete/format/wipe command."

        for pat in HIGH_IMPACT_TOOLS:
            if pat in t:
                return True, f"AI tried to run high-impact tool '{tool_name}' (requires your permission)."

        if self.security_mode == "STRICT":
            for pat in STRICT_MODE_EXTRA_TOOLS:
                if pat in t:
                    return True, f"Strict Mode: '{tool_name}' modifies files or sends data externally."

        if self.security_mode == "FAMILY_SAFE":
            for pat in FAMILY_MODE_EXTRA_TOOLS:
                if pat in t:
                    return True, f"Family-Safe Mode: '{tool_name}' blocked pending owner approval."

        return False, ""

    def evaluate(
        self,
        session_id: str,
        method: str,
        tool_name: str,
        arguments: Any,
        approval_token: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            self.metrics["total_evaluated"] += 1

            if self.pause_all_ai:
                self.metrics["paused_blocks"] += 1
                return {
                    "allowed": False,
                    "http_code": 503,
                    "rpc_code": -32099,
                    "plain_reason": "PAUSE ALL AI is ON - all assistant actions are frozen until you unpause.",
                    "approval_id": None,
                }

            if method != "tools/call":
                self.metrics["allowed"] += 1
                return {"allowed": True, "http_code": 200, "rpc_code": 0, "plain_reason": "Allowed", "approval_id": None}

            sig = self._call_sig(session_id, tool_name, arguments)

            if approval_token:
                tok_rec = self._issued_tokens.get(approval_token)
                if tok_rec and not tok_rec["used"] and tok_rec["sig"] == sig:
                    tok_rec["used"] = True
                    self.metrics["human_approved"] += 1
                    self.metrics["allowed"] += 1
                    return {"allowed": True, "http_code": 200, "rpc_code": 0, "plain_reason": "Allowed via 1-time human approval", "approval_id": None}

            is_hi, hi_reason = self._classify_high_impact(tool_name, arguments)
            if is_hi and self.require_approval_for_high_impact:
                self.metrics["high_impact_held"] += 1
                aid = f"HOME-{secrets.token_hex(4).upper()}"
                self._pending[aid] = {
                    "approval_id": aid,
                    "session_id": session_id,
                    "tool_name": tool_name,
                    "arguments": arguments,
                    "plain_reason": hi_reason,
                    "sig": sig,
                    "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
                return {
                    "allowed": False,
                    "http_code": 200,
                    "rpc_code": -32010,
                    "plain_reason": f"{hi_reason} (Open Tab 03 to Approve or Deny ticket {aid})",
                    "approval_id": aid,
                }

            sess = self._sessions.setdefault(session_id, {"steps": 0, "last_sig": "", "repeat": 0})
            sess["steps"] += 1
            if sess["last_sig"] == sig:
                sess["repeat"] += 1
            else:
                sess["last_sig"] = sig
                sess["repeat"] = 1

            if sess["repeat"] >= self.max_repeat_same_call or sess["steps"] > self.max_steps_per_session:
                self.metrics["loop_trips"] += 1
                return {
                    "allowed": False,
                    "http_code": 200,
                    "rpc_code": -32011,
                    "plain_reason": (
                        f"Stopped runaway AI loop: '{tool_name}' repeated {sess['repeat']}x in a row."
                        if sess["repeat"] >= self.max_repeat_same_call
                        else f"Stopped runaway AI session: exceeded {self.max_steps_per_session} calls in one session."
                    ),
                    "approval_id": None,
                }

            self.metrics["allowed"] += 1
            return {"allowed": True, "http_code": 200, "rpc_code": 0, "plain_reason": "Allowed", "approval_id": None}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "security_mode": self.security_mode,
                "pause_all_ai": self.pause_all_ai,
                "pending_count": len(self._pending),
                "metrics": dict(self.metrics),
            }
