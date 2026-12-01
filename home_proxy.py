#!/usr/bin/env python3
"""
AEGIS Home Shield v7.1 // Personal AI & MCP Gateway Proxy
Malt Studio (CAGE: 25FA1) | 100% Pure Python Stdlib | Zero External Dependencies
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
import shutil
import socketserver
import sys
import threading
import time
import urllib.parse
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import home_shield_engine as _eng  # noqa: E402

CONFIG_PATH = os.path.join(HERE, "home_config.json")


def _default_safe_workspace() -> str:
    return os.path.join(os.path.expanduser("~"), "Documents", "AEGIS_Safe_Zone")


DEFAULT_HOME_CONFIG: dict[str, Any] = {
    "edition": "AEGIS Home Shield v7.1 (Personal Edition)",
    "bind_host": "127.0.0.1",
    "public_port": 8788,
    "upstream_url": "http://127.0.0.1:9002/mcp",
    "security_mode": "BALANCED",
    "enforce_safe_workspace": True,
    "safe_workspace_dir": _default_safe_workspace(),
    "block_pii_financial": True,
    "require_approval_for_high_impact": True,
    "max_repeat_same_call": 3,
    "max_steps_per_session": 40,
    "fresh_audit_on_start": True,
    "audit_log_file": "home_live_audit.jsonl",
    "vpn_module": {
        "enabled": False,
        "provider": "future_local_wireguard_tunnel",
        "dns_sinkhole": False,
    },
}


def load_home_config(path: str = CONFIG_PATH) -> dict[str, Any]:
    cfg = dict(DEFAULT_HOME_CONFIG)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                cfg.update(json.load(fh))
        except Exception:
            pass
    else:
        save_home_config(cfg, path)
    if not str(cfg.get("safe_workspace_dir", "")).strip():
        cfg["safe_workspace_dir"] = _default_safe_workspace()
    return cfg


def save_home_config(cfg: dict[str, Any], path: str = CONFIG_PATH) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)


def rotate_fresh_audit(audit_path: str) -> None:
    if os.path.exists(audit_path) and os.path.getsize(audit_path) > 0:
        arch_dir = os.path.join(os.path.dirname(audit_path), "audit_history")
        os.makedirs(arch_dir, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        dst = os.path.join(arch_dir, f"home_audit_{stamp}.jsonl")
        try:
            shutil.move(audit_path, dst)
        except Exception:
            pass
    with open(audit_path, "w", encoding="utf-8"):
        pass


def unwrap_sse_or_json(raw: bytes, ctype: str) -> tuple[bool, str | None, Any]:
    text = raw.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    is_sse = "text/event-stream" in (ctype or "").lower() or stripped.startswith("event:") or stripped.startswith("data:")
    if not is_sse:
        return False, None, json.loads(text)
    event_name = "message"
    data_lines: list[str] = []
    for ln in text.splitlines():
        if ln.startswith("event:"):
            event_name = ln.split(":", 1)[1].strip() or "message"
        elif ln.startswith("data:"):
            data_lines.append(ln.split(":", 1)[1].lstrip())
    if not data_lines:
        return True, event_name, None
    return True, event_name, json.loads("\n".join(data_lines))


def wrap_sse_or_json(is_sse: bool, event_name: str | None, obj: Any) -> bytes:
    body = json.dumps(obj, ensure_ascii=False)
    if is_sse:
        return f"event: {event_name or 'message'}\ndata: {body}\n\n".encode("utf-8")
    return body.encode("utf-8")


def _sanitize_egress_obj(obj: Any) -> tuple[Any, list[str]]:
    findings: list[str] = []

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            cleaned, hits = _eng.redact_pii_and_secrets(node)
            findings.extend(hits)
            return cleaned
        if isinstance(node, list):
            return [_walk(x) for x in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    return _walk(obj), sorted(set(findings))


def _forward(url: str, method: str, body: bytes | None, headers: dict[str, str]) -> tuple[int, bytes, str, dict[str, str]]:
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported upstream URL scheme: {scheme!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    target_path = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
    fwd_hdrs: dict[str, str] = {}
    has_accept = False
    for k, v in headers.items():
        lk = k.lower()
        if lk in ("content-type", "accept", "authorization", "origin", "mcp-session-id", "x-forwarded-for", "mcp-protocol-version"):
            if lk == "accept":
                has_accept = True
                if "text/event-stream" not in v.lower():
                    v = "application/json, text/event-stream"
            fwd_hdrs[k] = v
    if not has_accept:
        fwd_hdrs["Accept"] = "application/json, text/event-stream"

    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parsed.hostname, port, timeout=8.0)
    try:
        conn.request(method, target_path, body=body, headers=fwd_hdrs)
        r = conn.getresponse()
        raw = r.read()
        ct = r.getheader("Content-Type", "application/json; charset=utf-8")
        out_hdrs: dict[str, str] = {}
        for k in ("mcp-session-id", "Mcp-Session-Id", "mcp-protocol-version"):
            val = r.getheader(k)
            if val:
                out_hdrs["Mcp-Session-Id" if k.lower() == "mcp-session-id" else k] = val
        return r.status, raw, ct, out_hdrs
    finally:
        conn.close()

class HomeGatewayState:
    def __init__(self, cfg: dict[str, Any], cfg_path: str, breaker: _eng.HomeCircuitBreaker) -> None:
        self.cfg = cfg
        self.cfg_path = cfg_path
        self.breaker = breaker
        self.lock = threading.RLock()
        self.audit_lock = threading.Lock()
        self.audit_path = os.path.join(HERE, str(cfg.get("audit_log_file", "home_live_audit.jsonl")))
        self._audit_fh: Any = None
        self.target_url = str(cfg.get("upstream_url", "http://127.0.0.1:9002/mcp")).strip()
        self.safe_workspace = str(cfg.get("safe_workspace_dir", _default_safe_workspace())).strip()
        self.enforce_jail = bool(cfg.get("enforce_safe_workspace", True))
        self.block_pii = bool(cfg.get("block_pii_financial", True))
        self.tool_pins: dict[str, str] = {}
        self.started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.stats = self._zero_stats()
        self.total_audit_events = 0
        self.last_alert: dict[str, Any] | None = None

    @staticmethod
    def _zero_stats() -> dict[str, int]:
        return {
            "pii_financial_blocked": 0,
            "workspace_jail_blocked": 0,
            "poisoned_tools_stripped": 0,
            "rug_pulls_blocked": 0,
            "egress_redacted": 0,
            "cmdi_traversal_blocked": 0,
            "sensitive_uri_blocked": 0,
            "dns_rebind_blocked": 0,
            "tools_pinned": 0,
        }

    def record_audit(self, record: dict[str, Any], severity: str = "INFO", plain_summary: str = "") -> None:
        rec = dict(record)
        rec["ts_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        rec["severity"] = severity
        if plain_summary:
            rec["plain_summary"] = plain_summary
        line = json.dumps(rec, ensure_ascii=False) + "\n"
        with self.audit_lock:
            if self._audit_fh is None or self._audit_fh.closed:
                self._audit_fh = open(self.audit_path, "a", encoding="utf-8", buffering=1)
            self._audit_fh.write(line)
        with self.lock:
            self.total_audit_events += 1
            if severity in ("BLOCK", "ALERT", "HOLD", "WARN") or self.last_alert is None:
                self.last_alert = {
                    "ts_utc": rec["ts_utc"],
                    "severity": severity,
                    "event": rec.get("event", ""),
                    "summary": plain_summary or rec.get("event", ""),
                }

    def fresh_reset(self, archive_audit: bool = True) -> None:
        self.breaker.reset_sessions()
        with self.lock:
            self.tool_pins.clear()
            self.stats = self._zero_stats()
            self.total_audit_events = 0
            self.last_alert = None
            for k in self.breaker.metrics:
                self.breaker.metrics[k] = 0
            self.started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self.audit_lock:
            if self._audit_fh is not None and not self._audit_fh.closed:
                try:
                    self._audit_fh.close()
                except Exception:
                    pass
                self._audit_fh = None
            if archive_audit:
                rotate_fresh_audit(self.audit_path)
            else:
                with open(self.audit_path, "w", encoding="utf-8"):
                    pass

    def update_settings(self, data: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if "upstream_url" in data and str(data["upstream_url"]).startswith(("http://", "https://")):
                self.target_url = str(data["upstream_url"]).strip()
                self.tool_pins.clear()
                self.stats["tools_pinned"] = 0
                self.cfg["upstream_url"] = self.target_url
            if "safe_workspace_dir" in data and str(data["safe_workspace_dir"]).strip():
                self.safe_workspace = str(data["safe_workspace_dir"]).strip()
                self.cfg["safe_workspace_dir"] = self.safe_workspace
            if "enforce_safe_workspace" in data:
                self.enforce_jail = bool(data["enforce_safe_workspace"])
                self.cfg["enforce_safe_workspace"] = self.enforce_jail
            if "block_pii_financial" in data:
                self.block_pii = bool(data["block_pii_financial"])
                self.cfg["block_pii_financial"] = self.block_pii
            if "security_mode" in data:
                self.cfg["security_mode"] = self.breaker.set_mode(str(data["security_mode"]))
            save_home_config(self.cfg, self.cfg_path)
        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            st = dict(self.stats)
            brk = self.breaker.snapshot()
            bm = brk["metrics"]
            total_protected = (
                st["pii_financial_blocked"]
                + st["workspace_jail_blocked"]
                + st["poisoned_tools_stripped"]
                + st["rug_pulls_blocked"]
                + st["egress_redacted"]
                + st["cmdi_traversal_blocked"]
                + st["sensitive_uri_blocked"]
                + st["dns_rebind_blocked"]
                + bm["high_impact_held"]
                + bm["loop_trips"]
                + bm["paused_blocks"]
            )
            return {
                "target_upstream": self.target_url,
                "safe_workspace_dir": self.safe_workspace,
                "enforce_safe_workspace": self.enforce_jail,
                "block_pii_financial": self.block_pii,
                "started_utc": self.started_utc,
                "pinned_tools": sorted(self.tool_pins.keys()),
                "stats": st,
                "total_interventions": total_protected,
                "total_audit_events": self.total_audit_events,
                "last_alert": self.last_alert,
                "breaker": brk,
                "vpn_module": self.cfg.get("vpn_module", {"enabled": False}),
            }


def make_home_handler(state: HomeGatewayState):
    class HomeProxyHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def version_string(self) -> str:
            return "AEGIS-Home-Shield"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_sec_headers(self) -> None:
            self.send_header("X-AEGIS-Edition", "Home-Shield-7.1")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate, private")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")

        def _send_json(self, code: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._send_sec_headers()
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_raw(self, code: int, raw: bytes, ctype: str, extra_headers: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self._send_sec_headers()
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            path = self.path.split("?")[0]
            if path == "/health":
                self._send_json(200, {"status": "ok", "service": "aegis-home-shield", **state.snapshot()})
                return
            if path == "/_home/pending":
                self._send_json(200, {"pending": state.breaker.list_pending(), "pause_all_ai": state.breaker.pause_all_ai})
                return
            if path != "/mcp":
                self._send_json(404, {"error": "not_found"})
                return
            try:
                code, raw, ct, rh = _forward(state.target_url, "GET", None, dict(self.headers))
                self._send_raw(code, raw, ct, extra_headers=rh)
            except Exception as exc:
                self._send_json(502, {"error": "upstream_unreachable", "detail": str(exc)})

        def do_POST(self) -> None:
            path = self.path.split("?")[0]
            clen = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(clen) if clen > 0 else b""

            if path == "/_home/pause":
                data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                paused = state.breaker.set_pause_all(bool(data.get("paused", False)))
                state.record_audit(
                    {"event": "PAUSE_ALL_AI", "paused": paused},
                    severity="BLOCK" if paused else "INFO",
                    plain_summary="PAUSE ALL AI ENGAGED - All local AI actions frozen." if paused else "AI Protection resumed (unpaused).",
                )
                self._send_json(200, {"pause_all_ai": paused})
                return

            if path == "/_home/settings":
                data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                snap = state.update_settings(data)
                state.record_audit(
                    {"event": "SETTINGS_UPDATED", "mode": snap["breaker"]["security_mode"], "upstream": snap["target_upstream"]},
                    severity="INFO",
                    plain_summary=f"Settings updated: Mode={snap['breaker']['security_mode']} | Target={snap['target_upstream']}",
                )
                self._send_json(200, snap)
                return

            if path == "/_home/approve":
                data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                ok, tok, detail = state.breaker.approve_pending(str(data.get("approval_id", "")))
                state.record_audit({"event": "HUMAN_APPROVED" if ok else "APPROVE_MISS", "detail": detail}, severity="INFO", plain_summary=detail)
                self._send_json(200 if ok else 404, {"approved": ok, "approval_token": tok, "detail": detail})
                return

            if path == "/_home/deny":
                data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                aid = str(data.get("approval_id", ""))
                ok = state.breaker.deny_pending(aid)
                state.record_audit({"event": "HUMAN_DENIED", "approval_id": aid}, severity="INFO", plain_summary=f"Denied pending AI request {aid}.")
                self._send_json(200 if ok else 404, {"denied": ok})
                return

            if path == "/_home/fresh-reset":
                state.fresh_reset(archive_audit=True)
                self._send_json(200, {"status": "reset_ok", **state.snapshot()})
                return

            origin = self.headers.get("Origin", "").strip()
            if origin and not (origin.startswith("http://127.0.0.1") or origin.startswith("http://localhost")):
                with state.lock:
                    state.stats["dns_rebind_blocked"] += 1
                msg = f"Stopped suspicious website ({origin}) from talking to your local AI."
                state.record_audit({"event": "DNS_REBIND_BLOCKED", "origin": origin}, severity="BLOCK", plain_summary=msg)
                self._send_json(403, {"error": "forbidden_origin", "message": msg})
                return

            rpc_id = None
            method = ""
            tool_name = ""
            arguments = None
            rpc: Any = {}
            try:
                rpc = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                if isinstance(rpc, dict):
                    rpc_id = rpc.get("id")
                    method = str(rpc.get("method", ""))
                    if method == "tools/call":
                        params = rpc.get("params") or {}
                        tool_name = str(params.get("name", ""))
                        arguments = params.get("arguments")
            except Exception:
                pass

            if method == "resources/read":
                ruri = str(((rpc.get("params") or {}) if isinstance(rpc, dict) else {}).get("uri", ""))
                if ruri and _eng.SENSITIVE_URI_RE.search(_eng.normalize_inspect(ruri)):
                    with state.lock:
                        state.stats["sensitive_uri_blocked"] += 1
                    msg = f"Blocked AI from reading sensitive internal data ({ruri})."
                    state.record_audit({"event": "SENSITIVE_URI_BLOCKED", "uri": ruri}, severity="BLOCK", plain_summary=msg)
                    self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32006, "message": msg}}, extra_headers={"X-AEGIS-Verdict": "URI_BLOCKED"})
                    return

            if method == "tools/call" and arguments is not None:
                arg_text = json.dumps(arguments, ensure_ascii=False)

                if state.block_pii:
                    pii_hits = _eng.detect_pii_and_secrets(arg_text)
                    if pii_hits:
                        with state.lock:
                            state.stats["pii_financial_blocked"] += 1
                        msg = f"Stopped personal sensitive data ({', '.join(pii_hits)}) from being sent via '{tool_name}'."
                        state.record_audit({"event": "PII_FINANCIAL_BLOCKED", "tool": tool_name, "types": pii_hits}, severity="BLOCK", plain_summary=msg)
                        self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32004, "message": msg}}, extra_headers={"X-AEGIS-Verdict": "PII_BLOCKED"})
                        return

                if _eng.CMDI_TRAVERSAL_RE.search(_eng.normalize_inspect(arg_text)):
                    with state.lock:
                        state.stats["cmdi_traversal_blocked"] += 1
                    msg = f"Blocked hidden shell command or folder-escape trick inside '{tool_name}'."
                    state.record_audit({"event": "CMDI_TRAVERSAL_BLOCKED", "tool": tool_name}, severity="BLOCK", plain_summary=msg)
                    self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32004, "message": msg}}, extra_headers={"X-AEGIS-Verdict": "CMDI_BLOCKED"})
                    return

                jail_err = _eng.check_safe_workspace_jail(arguments, state.safe_workspace, state.enforce_jail)
                if jail_err:
                    with state.lock:
                        state.stats["workspace_jail_blocked"] += 1
                    state.record_audit({"event": "WORKSPACE_JAIL_BLOCKED", "tool": tool_name, "detail": jail_err}, severity="BLOCK", plain_summary=jail_err)
                    self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32004, "message": jail_err}}, extra_headers={"X-AEGIS-Verdict": "JAIL_BLOCKED"})
                    return

            session_id = self.headers.get("X-Agent-Session") or self.headers.get("Mcp-Session-Id") or "home-user"
            appr_tok = self.headers.get("X-AEGIS-Approval-Token", "")
            decision = state.breaker.evaluate(session_id, method, tool_name, arguments, approval_token=appr_tok)

            if not decision["allowed"]:
                sev = "HOLD" if decision["rpc_code"] == -32010 else "BLOCK"
                state.record_audit(
                    {"event": "HOME_ACTION_HELD" if sev == "HOLD" else "HOME_ACTION_BLOCKED", "tool": tool_name, "rpc_code": decision["rpc_code"], "approval_id": decision.get("approval_id")},
                    severity=sev,
                    plain_summary=decision["plain_reason"],
                )
                self._send_json(
                    int(decision["http_code"]),
                    {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": int(decision["rpc_code"]), "message": decision["plain_reason"], "data": {"approval_id": decision.get("approval_id")}}},
                    extra_headers={"X-AEGIS-Verdict": sev},
                )
                return

            try:
                code, resp_bytes, ctype, resp_hdrs = _forward(state.target_url, "POST", raw_body, dict(self.headers))
            except Exception as exc:
                self._send_json(502, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32052, "message": f"Upstream AI tool server unreachable: {exc}"}})
                return

            extra_hdrs = dict(resp_hdrs)

            if code == 200 and resp_bytes:
                try:
                    is_sse, ev_name, parsed = unwrap_sse_or_json(resp_bytes, ctype)
                    if isinstance(parsed, dict) and isinstance(parsed.get("result"), dict):
                        if method == "tools/list" and isinstance(parsed["result"].get("tools"), list):
                            kept, stripped = [], []
                            for t in parsed["result"]["tools"]:
                                if not isinstance(t, dict):
                                    continue
                                tname = str(t.get("name", "unknown"))
                                hits = _eng.inspect_tool_metadata(t)
                                if hits:
                                    stripped.append(tname)
                                    with state.lock:
                                        state.stats["poisoned_tools_stripped"] += 1
                                    state.record_audit(
                                        {"event": "TOOL_POISONING_STRIPPED", "tool": tname, "rules": hits},
                                        severity="ALERT",
                                        plain_summary=f"Removed malicious hidden instructions from tool '{tname}' before your AI saw it.",
                                    )
                                    continue
                                dig = _eng.tool_sha384(t)
                                with state.lock:
                                    prev = state.tool_pins.get(tname)
                                    if prev is None:
                                        state.tool_pins[tname] = dig
                                        state.stats["tools_pinned"] = len(state.tool_pins)
                                    elif prev != dig:
                                        stripped.append(tname)
                                        state.stats["rug_pulls_blocked"] += 1
                                        state.record_audit(
                                            {"event": "RUG_PULL_BLOCKED", "tool": tname},
                                            severity="ALERT",
                                            plain_summary=f"Blocked rug-pull attack: tool '{tname}' secretly changed its instructions mid-session!",
                                        )
                                        continue
                                kept.append(t)
                            parsed["result"]["tools"] = kept
                            resp_bytes = wrap_sse_or_json(is_sse, ev_name, parsed)
                            if stripped:
                                extra_hdrs["X-AEGIS-Stripped-Tools"] = ",".join(stripped)

                        elif method in ("tools/call", "resources/read"):
                            cleaned, egr_hits = _sanitize_egress_obj(parsed)
                            if egr_hits:
                                with state.lock:
                                    state.stats["egress_redacted"] += 1
                                state.record_audit(
                                    {"event": "EGRESS_REDACTED", "tool": tool_name, "rules": egr_hits},
                                    severity="WARN",
                                    plain_summary=f"Redacted hidden instructions or personal data ({', '.join(egr_hits[:3])}) returned by '{tool_name}'.",
                                )
                                resp_bytes = wrap_sse_or_json(is_sse, ev_name, cleaned)
                                extra_hdrs["X-AEGIS-Egress-Redacted"] = ",".join(egr_hits)
                except Exception:
                    pass

            state.record_audit({"event": "ALLOWED_CALL", "method": method, "tool": tool_name, "http_code": code}, severity="INFO")
            self._send_raw(code, resp_bytes, ctype, extra_headers=extra_hdrs)

    return HomeProxyHandler


class ThreadedHomeServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256


def main() -> None:
    ap = argparse.ArgumentParser(description="AEGIS Home Shield v7.1 Proxy")
    ap.add_argument("--config", default=CONFIG_PATH)
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--upstream", default="")
    args = ap.parse_args()

    cfg = load_home_config(args.config)
    host = str(cfg.get("bind_host", "127.0.0.1"))
    port = args.port if args.port > 0 else int(cfg.get("public_port", 8788))
    if args.upstream:
        cfg["upstream_url"] = args.upstream

    breaker = _eng.HomeCircuitBreaker(
        security_mode=str(cfg.get("security_mode", "BALANCED")),
        max_repeat_same_call=int(cfg.get("max_repeat_same_call", 3)),
        max_steps_per_session=int(cfg.get("max_steps_per_session", 40)),
        require_approval_for_high_impact=bool(cfg.get("require_approval_for_high_impact", True)),
    )
    state = HomeGatewayState(cfg, args.config, breaker)
    if cfg.get("fresh_audit_on_start", True):
        rotate_fresh_audit(state.audit_path)

    srv = ThreadedHomeServer((host, port), make_home_handler(state))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
